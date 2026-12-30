"""The key a member could take through an envelope the server lost
(R13 removed-holds-key, pin-reconcile review 1 B1).

A grant this account sent reached the server, and the member could open the
folder's key from it while the server held it. The server then went back (a
backup restore, or a reseed from a log without the grant) and lost the
envelope; a full resync takes the server's state (RC1 rule (b)) and drops it
here too. Before, nothing remembered that the member knows that key: the
re-key of their removal finds a member's folders through their envelopes and
the log's access, and neither named the folder any more. Removed - before the
full resync (the log it follows says so) or later - the member kept the
folder's current key and read every later write there.

The dropped envelope's key is noted as one its member knew
(pending_states.note_withdrawn_holder, as for an envelope withdrawn without a
re-key, SM24a). A member the server's log has removed is queued for the
re-key at once; one removed later is queued by the pull that brings the
removal (pending_states.requeue_withdrawn_holders). The re-key goes with the
next 'sezam push' (revocation.push_with_queued_revocations), as for a
revocation: nothing is sent after the rollback without the user's command
(D1), and the queue is a pending state 'sezam status' names.
"""

from __future__ import annotations

from .. import teamlog
from . import pending_states
from .team_log_state import local_team_state, projected_team_state


def note_dropped_envelopes(db, user_id: str, kept: set[str]) -> None:
    """Note the key of each envelope this account sealed for another member
    that the full resync drops (not in ``kept``: what the server serves and
    what goes out again). Inside the resync's transaction, before the prune.

    Only this account's envelopes: rekey_after_revocation takes a noted key
    as sealed here, past its filter of keys this account cannot open
    (Review 7c10379); another admin account notes its own (review 1 B1)."""
    for row in db.fetchall(
        "SELECT id, dek_id, user_id FROM access_envelopes WHERE created_by = ? AND user_id != ?",
        (user_id, user_id),
    ):
        if row["id"] not in kept:
            pending_states.note_withdrawn_holder(db, row["dek_id"], row["user_id"])


def queue_removed_holders(db, user_id: str) -> None:
    """An admin queues the re-key of each noted holder the log has removed
    and no change waiting here adds back."""
    team = local_team_state(db)
    if team is None or not teamlog.is_admin(team, user_id):
        return
    projected = projected_team_state(db, user_id) or team

    def removed(member_id: str) -> bool:
        member, after = team.members.get(member_id), projected.members.get(member_id)
        return member is not None and not member.active and (after is None or not after.active)

    pending_states.requeue_withdrawn_holders(db, removed)
