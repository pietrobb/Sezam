"""Following a server team log that forks from this device's copy (goal #442,
review 18c300f R16-H1). Split out of team_log_local so that module stays
within the size the review 6 split set (tests/test_review6_sync_client_split.py).

U7d (docs/CORE_UNIFICATION.md): where the log forks, whether it is followed,
what is made again and what is withdrawn are the core's
(core/src/teamlog/fork_follow.rs, tests/vectors/team_log_fork_follow.json);
this module fetches, replays and stores.

``client`` is the SyncClient (``_db``, ``_request``, ``_user_id``, ``_keypair``).
"""

from __future__ import annotations

import logging
from contextlib import nullcontext

from .. import teamlog
from . import oplock, pending_states, sync_core, team_log_withdrawn, unnamed_removal
from ..models import new_ulid
from .team_log_state import FETCH_PAGES, _set_queued_changes, queued_changes

logger = logging.getLogger(__name__)

# Review 1 of d14-tl: a lost change of another account waits until its author
# makes it again. An author that handed the admin role away for good, or whose
# user discarded the change, never does: the device waited for good (x1). The
# user's way out: 'sezam team-log follow-server FINGERPRINT' once they confirmed
# out of band that the author gave it up and the fingerprint of the admin at
# the server's head. The hashes given up, and the wait the pending state names.
GIVEN_UP_META = "team_log_given_up"
FORK_WAIT_META = "team_log_fork_waits"
AUTHOR_REMAKES = "once its author makes that change again"
# Review 2 of d14-tl: the fingerprint compared is the one the head admin's own
# device shows. In a hand-over for good the author is no admin there: its
# device shows its own fingerprint, which follow-server refuses.
HEAD_ADMIN_CHECK = ("ask the author whether they gave that change up; compare the fingerprint of the admin "
                    "at the server's head{admins} with the one that admin's own device shows ('sezam "
                    "fingerprint' run on that admin's device, which is not the author's once the role "
                    "stayed with another member); then 'sezam team-log follow-server FINGERPRINT'")


def given_up(db) -> set[str]:
    return set(db.get_meta_json(GIVEN_UP_META) or [])


def fork_wait(db):
    """Why this device waits for a lost change of another account, or None."""
    return db.get_meta(FORK_WAIT_META)


def wait_ended(db) -> None:
    if db.get_meta(FORK_WAIT_META) is not None:
        db.execute("DELETE FROM vault_meta WHERE key = ?", (FORK_WAIT_META,))


def _head_admins(records: list[dict]) -> dict[str, str]:
    """fingerprint -> user id of each admin at the head of ``records``."""
    from ..crypto.keys import compute_fingerprint

    try:
        state = teamlog.replay(records)
    except teamlog.TeamLogError:
        return {}
    return {
        compute_fingerprint(bytes.fromhex(m.signing_pk), bytes.fromhex(m.encryption_pk)): uid
        for uid, m in state.members.items() if teamlog.is_admin(state, uid)
    }


def _served(client, server_head: dict) -> list[dict]:
    records: list[dict] = []
    for _ in range(FETCH_PAGES):
        page = client._request("GET", f"/api/team-log?since={len(records) - 1}", auth=True).get("records") or []
        page = page[:max(server_head["seq"] + 1 - len(records), 0)]
        if not page:
            break
        records.extend(page)
        if len(records) > server_head["seq"]:
            break
    return records


def _settled_there(local: teamlog.TeamState, copy: list[dict], served: list[dict],
                   there: teamlog.TeamState) -> set[str]:
    """The lost re-keys nobody makes again, as the admin this device's own
    copy names settled them on the server's side (``there``: its replay) after
    the fork: a re-key of a folder keyed there or waiting for none there.
    (What a member removed there was given: unnamed_removal.moot.)

    D4 (1), H1: a re-key the server lost with its key is not made again, a
    new one takes its place (SyncClient._drop_rekeys_the_server_lost). The
    core excuses only a re-key off the very same key:
    a member who had synced two re-keys of a folder waited for good. What a
    re-key was for (a removal, a lower level) is a record of its own and
    still waited for. An admin only the server's side names settles nothing
    (R16-H1: a hand-over the server kept).

    Review 2 B1: the reason may be gone there (a member lowered after the
    backup is a reader or removed again), then nobody keys the folder at all.
    With its reason there (stale, or a former admin who holds the key) the
    re-key is still to come: waited for."""
    lost = {teamlog.record_hash(record): teamlog.parse_body(record["body"]) for record in copy}
    theirs = [body for record in served if teamlog.record_hash(record) not in lost
              for body in [teamlog.parse_body(record["body"])] if teamlog.is_admin(local, body["author"])]
    keyed = {body["data"]["folder"] for body in theirs if body["type"] == "folder.key"}
    if all(teamlog.is_admin(local, uid) for uid in there.members if teamlog.is_admin(there, uid)):
        keyed |= {f for f in there.folders if teamlog.may_seal(there, f) and not there.former_admins.get(f)}
    return {hash_ for hash_, body in lost.items()
            if body["type"] == "folder.key" and body["data"]["folder"] in keyed}


def passed_rotations(copy: list[dict], served: list[dict], mine: teamlog.TeamState, there: teamlog.TeamState,
                     user_id: str, held: list[str] | None, withdrawn: frozenset[str]) -> dict:
    """What the core is asked about a fork whose two sides took different
    identity rotations (member.keys) to the same keys: {moot, served, held,
    withdrawn}, the arguments of its split.

    I20 (SecondAdminMachine, deep run on 9a7b17a): laptop B rotated twice
    (K1 -> K2 -> K3), the server lost its log, and laptop A, behind both, took
    K3 over and put the log back with the one link it can sign, K1 -> K3 (R15,
    SM21). Then the server lost its database, or went back to a backup, and
    held B's log again. A refused K2 as "keys this device does not hold", for
    good; so did B, which had withdrawn its own two when it followed A's link.
    A member who had seen K2 waited for a rotation nobody makes again.

    The last member.keys carries a proof by its new keys over the hash of all
    before it (new_key_message), so whoever holds those keys made or accepted
    every step to them; nobody else puts one in. An account whose keys
    ``there`` are the ones this copy names, or went on from them (this
    account: or are the ones it holds), lost nothing by the way it came to
    them: ``moot`` names its rotations lost here. ``served`` leaves this
    account's out but for the last, where the log ends on keys it came to
    here too or holds, and ``held`` is what that one must name (not a rotation
    this device has still to send).

    Review 1 B1: this account went on to K4, and the server is back on K3.
    Its last lost rotation is linked again, from the keys the server is on to
    the ones held (core: linked_again), or not at all; those before it only
    led there, and are ``moot`` too.

    A rotation withdrawn here is followed again only to the keys this copy
    names, or where this device withdrew all this account made there: keys
    this copy left behind may be stolen, and sign more. The page's
    TL.passedRotations, the phone's teamLogPassedRotations."""
    def keys(state: teamlog.TeamState, uid: str) -> list[str]:
        member = state.members.get(uid)
        return [] if member is None else [member.signing_pk, member.encryption_pk]

    def past_the_fork(records: list[dict], others: list[dict]) -> list[tuple[str, dict]]:
        known = {teamlog.record_hash(record) for record in others}
        hashed = [(teamlog.record_hash(record), record) for record in records]
        return [(hash_, teamlog.parse_body(record["body"])) for hash_, record in hashed if hash_ not in known]

    def way(records: list[tuple[str, dict]], uid: str) -> dict[str, list[str]]:
        return {hash_: [body["data"]["signing_pk"], body["data"]["encryption_pk"]] for hash_, body in records
                if body["type"] == "member.keys" and body["author"] == uid}

    lost, made = past_the_fork(copy, served), past_the_fork(served, copy)
    end = keys(there, user_id)
    named = user_id in there.members and end == keys(mine, user_id)
    own = list(way(made, user_id)) if named or end == held or end in way(lost, user_id).values() else []
    moot: set[str] = set()
    for uid in there.members:
        steps = list(way(lost, uid))
        if keys(mine, uid) in (keys(there, uid), *way(made, uid).values()):
            moot.update(steps)
        elif uid == user_id:
            moot.update(steps[:-1])
    if named or withdrawn.issuperset(hash_ for hash_, body in made if body["author"] == user_id):
        withdrawn = withdrawn.difference(own)
    return {
        "moot": moot,
        "served": [record for record in served if teamlog.record_hash(record) not in own[:-1]],
        "held": end if named and own else held,
        "withdrawn": withdrawn,
    }


def _note_who_held_the_replaced_keys(db, user_id: str, lost: list[dict]) -> None:
    """Of each folder this account's lost records re-keyed: whoever they gave
    or took access there may hold the key replaced, and the folder is back on
    it. The next push re-keys it once more, unless the log gives them the
    folder by then (crud._handover_rekey_rows).

    Review 3 B1: Eve got write after the backup, took K1 and was lowered (K1
    to K2); the second desktop removed her after the restore. The log served
    never named her in the folder, so it waited for no re-key, and the lost
    one had withdrawn her envelope (nothing for lost_grant_keys to note): new
    items went under a key she holds. This account's records only: a member's
    device makes no re-key."""
    own = [body for record in lost for body in [teamlog.parse_body(record["body"])] if body["author"] == user_id]
    replaced = [(b["data"]["folder"], b["data"]["prev_dek_id"]) for b in own if b["type"] == "folder.key"]
    for grant in (b["data"] for b in own if b["type"] == "access.set"):
        for folder, key in replaced:
            if key is not None and folder == grant["folder"]:
                pending_states.note_leaked_grant(db, key, grant["user_id"])


def _without_what_a_lost_removal_took(remake: list[dict], lost: list[dict], there: list[dict], user_id: str) -> list[dict]:
    """``remake`` without what a member was given before the removal of them
    this device lost too, where that removal stands on the server's side: it is
    not made again, so the grant went out alone and gave a removed member the
    folder back (review 1 of int10-b, B1). What was given after it stays.
    A hand-over to that member goes with both halves, as in
    SyncClient._drop_access_removed_since. The page's TL.forkRemovals and the
    phone's teamLogForkRemovals do the same."""
    gone = {body["data"]["user_id"] for body in there if body["type"] == "member.remove"}
    last = {body["data"]["user_id"]: body["seq"] for body in lost if body["type"] == "member.remove"}
    kept, handed = [], False
    for body in remake:
        member, role = body["data"].get("user_id"), body["data"].get("role")
        taken = member in gone and body["seq"] < last.get(member, 0)
        handed = handed or taken and role == "admin"
        if not taken and not (handed and member == user_id and role == "member"):
            kept.append(body)
    return kept


def follow_fork(client, local: teamlog.TeamState, server_head: dict):
    """Follow a server log that forks from the local copy, as far as the
    core allows; this account's lost changes that are not on the server's
    side are queued again. (state, None), or (None, why not) - the mismatch
    stands.

    Goal #442 (bg344 random run of TeamLogMachine on a3f84bb): the server
    lost its log, and the admin's device A put back its shorter copy with
    the link of its own rotation; B, which held the grant A had not
    pulled, stayed on 'went back' for good. Nothing of B's is lost: each
    change it made goes out again on the new head (or is set aside,
    shown by 'sezam team-log queue').

    Review 18c300f R16-H1: every fork of this account's records was
    followed. The server keeps what it refused, so a hand-over the admin
    had seen refused (and removed Bob since) made Bob the admin, and a
    dropped identity rotation named keys nobody holds. A member's device
    never followed a fork, also not once the admin's device had made the
    lost changes again on the server's side: 'does not replay' for good.
    """
    db = client._db
    records = _served(client, server_head)
    try:
        state = teamlog.replay(records)
    except teamlog.TeamLogError:
        return None, None
    rows = db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")
    whole = copy = [{"body": row["body"], "sig": row["sig"]} for row in rows]
    keypair = getattr(client, "_keypair", None)
    held = None if keypair is None else [keypair.signing_pk.hex(), keypair.encryption_pk.hex()]
    try:
        moot = unnamed_removal.moot(copy, records)
    except teamlog.TeamLogError:
        return None, None  # a served record that is none: the core stands on it too
    passed = passed_rotations(whole, records, local, state, client._user_id, held, team_log_withdrawn.withdrawn(db))
    moot |= passed["moot"]
    gone = sorted(given_up(db) | moot | _settled_there(local, whole, records, state))

    def split_of(copy: list[dict]) -> dict:
        return sync_core.call(
            "team_log_fork_split", local=copy, served=passed["served"], user_id=client._user_id,
            held_keys=passed["held"], withdrawn=sorted(passed["withdrawn"]), given_up=gone,
        )

    split = split_of(copy)
    if unnamed_removal.HALF_READMIT in split.get("refusal", ""):
        copy = unnamed_removal.without_half_readmits(copy, records)
        split = split_of(copy)
        if "stand" in split:  # the served log starts with what is left: nothing else was lost
            split = {"fork": len(copy), "missing": [], "relink": False}
    if "refusal" in split:
        refusal = split["refusal"]
        if AUTHOR_REMAKES in refusal:
            admins = ", ".join(f"{uid} ({fp})" for fp, uid in sorted(_head_admins(records).items()))
            refusal += ("; if its author gave that change up (handed the admin role away for good, or "
                        "discarded it): " + HEAD_ADMIN_CHECK.format(admins=f", {admins or 'none'},"))
            db.set_meta(FORK_WAIT_META, refusal)
        return None, refusal
    if "stand" in split:
        return None, None
    fork = split["fork"]
    # Not of this account's rotations that only led to the last one (passed_rotations).
    missing = [seq for seq in split["missing"] if teamlog.record_hash(whole[seq]) not in passed["moot"]]
    old = client._pending_old_keypair() if keypair is not None and split["relink"] else None
    try:
        old_pk = None if old is None else old.signing_pk.hex()
    finally:
        if old is not None:
            old.zeroize()
    take = sync_core.call(
        "team_log_fork_take", state=state.to_core(), head=server_head, lost=whole[fork:],
        missing=missing, user_id=client._user_id, held_keys=held, old_signing_pk=old_pk,
    )
    if "stand" in take:
        return None, None
    # A rotation linked again is signed again on that head by the push
    # (add_identity_team_record), so nothing is lost by following.
    plan = take["follow"]
    batch = new_ulid()  # set aside together or not at all, as they were made
    lost, there = ([teamlog.parse_body(record["body"]) for record in log[fork:]] for log in (whole, records))
    requeued = [[body["type"], {**body["data"], "_batch": batch}]
                for body in _without_what_a_lost_removal_took(plan["remake"], lost, there, client._user_id)]
    with db.transaction(immediate=True):
        if client._local_head_seq() != local.head_seq:
            return None, None  # another process moved the copy meanwhile: the next pull compares again
        db.execute("DELETE FROM team_log WHERE seq >= ?", (fork,))
        # Capability finding 505: this account's records left behind are
        # withdrawn - a server serving them again later is not followed
        # (their changes go out again, or are set aside).
        team_log_withdrawn.withdraw(db, plan["abandoned"])
        client._store_team_log(records[fork:], state)
        if requeued:
            _set_queued_changes(db, requeued + queued_changes(db))
        # All that was lost, a half readmit left out above too: it took a grant
        # from before it along, and who had that grant holds the key.
        _note_who_held_the_replaced_keys(db, client._user_id, whole[fork:])
        # R17-N8, capability finding 691: a removal on the server's side
        # takes what waits here for the member (the lost changes made again
        # too), as on a plain pull; one this device lost it knew of already
        # (and took what came before it: _without_what_a_lost_removal_took).
        # Not one of a member the served log did not name (R13 lost grant A):
        # that one was removed there, whatever was lost here before it (the
        # pair's member.add is the lost one itself where the fork follows it:
        # the same bytes on the same head).
        known = {teamlog.change_key(teamlog.parse_body(row["body"])) for row in rows[fork:]}
        made = [(record, teamlog.parse_body(record["body"])) for record in records[fork:]]
        unnamed = unnamed_removal.pairs(teamlog.parse_body(record["body"]) for record in records)
        client._drop_access_removed_since(unnamed_removal.first_half(whole, records) + [
            record for record, body in made if teamlog.change_key(body) not in known
            or body["type"] == "member.remove" and body["data"]["user_id"] in unnamed])
    logger.warning("Followed the server's team log from record %s, which forks from this device's copy; "
                   "%s own change(s) queued again", fork, len(requeued))
    return state, None


def follow_server(client, fingerprint: str) -> list[str]:
    """'sezam team-log follow-server FINGERPRINT' (review 1 of d14-tl): follow
    the server's log, which forks from this device's copy and lacks changes
    of other accounts this device saw, without those changes. The user
    confirmed out of band that their author gave them up and that
    ``fingerprint`` is the one the admin at the server's head shows. Only the
    records lost now are given up; this account's own lost changes are made
    again as on any fork, and every other refusal stands (R16-H1: a third
    device cannot tell a hand-over kept by the server from one made, so only
    its user decides). Returns the hashes given up."""
    from .team_log_state import TeamLogMismatch
    from .team_migration import same_fingerprint

    db = client._db
    path = getattr(db, "path", None)
    with oplock.exclusive(path) if path is not None else nullcontext():
        server_head = client._request("GET", f"/api/team-log?since={client._local_head_seq()}", auth=True).get("head")
        try:
            client._sync_team_log(server_head)
            return []  # followed (or nothing to follow): nothing is given up
        except TeamLogMismatch as exc:
            if AUTHOR_REMAKES not in str(exc):
                raise
        records = _served(client, server_head)
        admins = _head_admins(records)
        if not any(same_fingerprint(fingerprint, fp) for fp in admins):
            raise ValueError("The fingerprint is not the one of the admin at the server's head; nothing was "
                             "followed. Compare it with them out of band.")
        copy = [{"body": r["body"], "sig": r["sig"]} for r in db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")]
        fork = next((i for i, (a, b) in enumerate(zip(copy, records))
                     if teamlog.record_hash(a) != teamlog.record_hash(b)), min(len(copy), len(records)))
        made = {teamlog.change_key(teamlog.parse_body(r["body"])) for r in records[fork:]}
        gone = []
        for record in copy[fork:]:
            body = teamlog.parse_body(record["body"])
            if body["author"] != client._user_id and teamlog.change_key(body) not in made:
                gone.append(teamlog.record_hash(record))
        db.set_meta_json(GIVEN_UP_META, sorted(given_up(db) | set(gone)))
        client._sync_team_log(server_head)  # follows now, or raises what else refuses it
        logger.warning("Followed the server's team log without %s lost change(s) of other accounts their "
                       "author gave up", len(gone))
        return gone
