"""A pending atomic batch without the accounts the server does not know yet.

After the server lost its database a member has no account there until its
own 'sezam server rejoin' (or registration): the server refuses each envelope
that names it ('unknown target user'), and with it the whole batch.
"""

from __future__ import annotations

from . import outbox, pending_states


def leave_out_absent_accounts(db, batch: dict, refused: list[dict]) -> set[str]:
    """Take the envelopes of the accounts ``refused`` names out of ``batch``
    (the pending re-key); returns their ids, empty when the refusal is another.

    The server holds no envelope for an account it does not know (the users
    foreign key), so a withdrawal is done. The new key's envelope stays
    queued, as every envelope for a member who has to rejoin: it goes with
    the first push after that (R18-M7, _envelopes_for_unknown_accounts).
    Resent whole, the batch was refused on every push and the folder waited
    for its re-key until every member was back, for good when one never came
    (D4 (1), H3; R12-TL1; stateful test p515 tl1; #513)."""
    withdrawals = {t["id"]: t["user_id"] for t in batch.get("envelope_tombstones") or []}
    ids = batch.get("object_ids") or []
    marks = ",".join("?" * len(ids))
    recipients = withdrawals | {row["id"]: row["user_id"] for row in db.fetchall(
        f"SELECT id, user_id FROM access_envelopes WHERE id IN ({marks})", tuple(ids))}
    if not refused or not all(
        c.get("error") == "unknown target user" and c.get("id") in recipients for c in refused
    ):
        return set()
    # The server names the first envelope it refuses: all of that account's go.
    absent = {recipients[c["id"]] for c in refused}
    out = {i for i, user_id in recipients.items() if user_id in absent}
    with db.transaction():
        for envelope_id in out & set(withdrawals):
            outbox.sent(db, outbox.ENVELOPE, envelope_id)  # SA2@75: else it waited for a rejoin
        pending_states.set_rekey_batch(db, {
            **batch,
            "envelope_tombstones": [t for t in batch.get("envelope_tombstones") or [] if t["id"] not in out],
            "object_ids": [i for i in ids if i not in out],
        })
    return out
