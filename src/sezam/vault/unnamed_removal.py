"""Removing a member the team log does not name (R13 lost grant, A).

An honest server that lost the end of its log, or a hostile one that cuts it,
leaves an admin with a log that does not name a member. The core refuses a
member.remove of a member the log does not know, so the removal left no record:
the desktop re-keyed nothing, and a device holding the longer log made its lost
member.add again and let the member back in.

Such a removal is signed as a pair now (revocation._remove_unnamed, the
page's webTeamRekeyPlan): a member.add and, right after it in the same append,
the member.remove. The log then names the member as removed and every device
goes by the log alone. The pair gives nobody anything: the member is in the
team for no record but the pair's own. A server can keep the member.add alone,
so its keys are none it vouched for: the ones the log named before, or for an
account it never named teamlog.removal_keys, which nobody holds and which
every client knows as no key of anybody's.

This module: who was removed that way (``unnamed``), which of their envelopes
go with the re-key, and which changes a log that lost records need not hold
again because of a removal there (``moot``).
"""

from __future__ import annotations

from typing import Iterable, Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from . import pending_states

# {envelope id: the folder key it was behind when first seen} (note_key_behind)
BEHIND_META = "removed_envelopes_behind"
# What a member is given, or holds, in the log: nothing of it is left to them
# once they are removed. (A removal is none of these.)
_ABOUT_A_MEMBER = ("member.add", "member.role", "member.keys", "access.set")


def pairs(bodies: Iterable[dict]) -> set[str]:
    """The members ``bodies`` (in log order) let in and removed in one go, and
    did not let in again since."""
    found, last = set(), None
    for body in bodies:
        if body["type"] == "member.add":
            found.discard(body["data"]["user_id"])
        if (
            last is not None and body["type"] == "member.remove" and last["type"] == "member.add"
            and body["data"]["user_id"] == last["data"]["user_id"] and body["author"] == last["author"]
        ):
            found.add(body["data"]["user_id"])
        last = body
    return found


def unnamed(db) -> set[str]:
    """Members removed while the log did not name them, by the log and by what
    this device still has to send (or the server refused)."""
    from .team_log_local import queued_changes, set_aside_changes

    waiting = [*queued_changes(db), *(item["change"] for item in set_aside_changes(db))]
    return pairs(teamlog.parse_body(row["body"]) for row in db.fetchall("SELECT body FROM team_log ORDER BY seq")) \
        | pairs({"type": kind, "data": data, "author": None} for kind, data in waiting)


def _opens(client, dek_id: str) -> bool:
    if client._dek_mgr is None:
        return False
    try:
        client._dek_mgr.unlock_dek(dek_id)  # cached by the key manager
    except (KeyError, CryptoError, ValueError):
        return False
    return True


def goes_with_their_rekey(client, team: teamlog.TeamState, signer: str, user_id: str, dek_id: str) -> bool:
    """Whether a refused envelope on a key the log knows is one the re-key of
    its removed member withdraws: this account's own (R16-N8), and anybody's to
    a member the log did not name when they were removed (the lost log may have
    had another admin). The latter only for a key this device opens: it makes
    no re-key of any other (R13 d15-sa review 5 B1)."""
    member = team.members.get(user_id)
    if member is not None and member.active:
        return False
    if member is not None and signer == client._user_id:
        return True
    return user_id in unnamed(client._db) and _opens(client, dek_id)


def note_key_behind(client, team: teamlog.TeamState, envelope_id: str, dek_id: str, user_id: str) -> None:
    """An envelope to a removed member on a key the log does not know: a later
    key of a team folder the log lost (a re-key made in the lost part), whose
    archive opens the folder's current key. Noted as a key they knew, so their
    re-key replaces it. The key that was current when the envelope was first
    seen, and no later one: those are not behind the lost key."""
    db = client._db
    lost_key = db.fetchone("SELECT node_id FROM deks WHERE id = ?", (dek_id,))
    if dek_id in team.dek_index or lost_key is None or lost_key["node_id"] not in team.folders:
        return
    current = teamlog.current_key(team, lost_key["node_id"])
    if not _opens(client, current):
        return
    behind = db.get_meta_json(BEHIND_META) or {}
    if envelope_id not in behind:
        db.set_meta_json(BEHIND_META, {**behind, envelope_id: current})
    pending_states.note_withdrawn_holder(db, behind.get(envelope_id, current), user_id)


def note_received_behind(client, team: Optional[teamlog.TeamState], envelope_id: str, dek_id: str, user_id: str) -> None:
    """``note_key_behind`` for an envelope that came only after the removal."""
    member = team.members.get(user_id) if team is not None else None
    if team is not None and (not member.active if member is not None else user_id in unnamed(client._db)):
        note_key_behind(client, team, envelope_id, dek_id, user_id)


def note_removed_keys(client, team: teamlog.TeamState, user_id: str) -> None:
    """``note_key_behind`` for every envelope of ``user_id`` this device knows,
    before their removal."""
    from .sync_writers import UNKNOWN_KEY_ENVELOPES_META

    held = [(r["id"], r["dek_id"]) for r in client._db.fetchall(
        "SELECT id, dek_id FROM access_envelopes WHERE user_id = ?", (user_id,))]
    held += [(envelope_id, obj.get("parent_ref")) for envelope_id, obj in
             (client._db.get_meta_json(UNKNOWN_KEY_ENVELOPES_META) or {}).items()
             if obj.get("target_user_id") == user_id]
    for envelope_id, dek_id in held:
        note_key_behind(client, team, envelope_id, dek_id, user_id)


def _past_the_fork(copy: list[dict], served: list[dict]) -> tuple[list[dict], list[dict]]:
    mine, theirs = ({teamlog.record_hash(r): r for r in records} for records in (copy, served))
    return [r for h, r in mine.items() if h not in theirs], [r for h, r in theirs.items() if h not in mine]


def first_half(copy: list[dict], served: list[dict]) -> list[dict]:
    """The member.remove right before the fork, where what ``copy`` lost starts
    with that member's member.add. R13 lost grant D: the lost readmit (both in
    one append) starts right at the head the server went back to, and the
    removal another device made there is its first half byte for byte. It
    counts as made there: on fc5eff8 the other half was made again, and the
    member the admin had removed got the next key."""
    lost, _theirs = _past_the_fork(copy, served)
    if not 0 < len(lost) < len(copy):
        return []
    record = copy[-len(lost) - 1]
    remove, add = (teamlog.parse_body(r["body"]) for r in (record, lost[0]))
    halves = (remove["type"], add["type"]) == ("member.remove", "member.add")
    return [record] if halves and remove["data"]["user_id"] == add["data"]["user_id"] else []


def refuse_half_a_removal(team: teamlog.TeamState, user_id: str) -> None:
    """A member the log holds as active on ``teamlog.removal_keys``: another
    device of the admin's removed them, and the server kept only the first half."""
    if teamlog.member_with_keys(team, user_id) is None:
        raise ValueError(
            f"{user_id} was removed from the team, but the server's team log lacks the end of that removal: nothing is "
            f"shared with them. Pull again; if it stays so, run 'sezam revoke-user {user_id}' here."
        )


def moot(copy: list[dict], served: list[dict]) -> set[str]:
    """The hashes of records in ``copy`` that only gave something to a member
    ``served``, which forks from it, removed (and maybe let in again since:
    what they had before does not come back). Their author does not make them
    again (fork_refusal leaves an own lost access.set to such a member out),
    so another account's device that waits for it waits for good. A
    grant left out gives nobody anything; every other lost record, a removal
    first of all, is still waited for (review 18c300f R16-H1).

    With a hand-over to that member goes its other half, the author's own step
    down: their devices leave out both (_drop_access_removed_since). What the
    member signed as the admin is waited for, but for what it gave somebody
    removed there too. So a former admin who undoes a hand-over this way, with the
    server's help, does it before the new admin's first re-key, on keys they
    hold anyway."""
    lost, theirs = _past_the_fork(copy, served)
    made = [teamlog.parse_body(r["body"]) for r in first_half(copy, served) + theirs]
    removed = {body["data"]["user_id"] for body in made if body["type"] == "member.remove"}
    found, handed_by = set(), None
    for record in lost:
        body = teamlog.parse_body(record["body"])
        author, data = body["author"], body["data"]
        gave = body["type"] in _ABOUT_A_MEMBER and data["user_id"] in removed
        if gave or body["type"] == "member.role" and data["user_id"] == author == handed_by:
            found.add(teamlog.record_hash(record))
        handed_by = author if gave and data.get("role") == "admin" else None
    return found


# core/src/teamlog/fork.rs: the refusal ``without_half_readmits`` answers.
HALF_READMIT = "it holds one half of the readmit"


def without_half_readmits(copy: list[dict], served: list[dict]) -> list[dict]:
    """``copy`` without the lost readmits (member.remove and member.add of one
    member, one append) ``served``, which forks from it, holds one half of, and
    without what else was lost about that member before them.

    R13 lost grant D (removal-unnamed review 3 N1): a member's readmit was lost
    with the end of the server's log, and another device removed them there. The
    core takes a readmit whole or not at all (a device follows no cut one), so
    every device that saw it refused the log for good. The half there is no half
    of it: both changes were made anew on the log without it, and they decide.
    Removed there, they stay removed (a removal this copy did not lose:
    _drop_access_removed_since); let in there, on the keys the readmit gave
    them, they are in as this copy has them, and nothing from before it comes
    back. What was lost after the readmit is waited for, or made again, as ever."""
    lost, theirs = _past_the_fork(copy, served)
    made = {teamlog.change_key(teamlog.parse_body(r["body"])) for r in theirs}
    bodies = [teamlog.parse_body(r["body"]) for r in lost]
    for at, (first, second) in enumerate(zip(bodies, bodies[1:])):
        user_id = first["data"].get("user_id")
        if (first["type"], second["type"], second["data"].get("user_id")) == ("member.remove", "member.add", user_id) \
                and (teamlog.change_key(first) in made) != (teamlog.change_key(second) in made):
            moot_too = [r for r, body in zip(lost[:at + 2], bodies) if body["data"].get("user_id") == user_id]
            return without_half_readmits([r for r in copy if r not in moot_too], served)
    return copy
