"""Server side of the signed team log (docs/DESIGN_TEAM_LOG.md §5, TL3).

The server stores the log and replays it with the very same rules as every
client (``sezam.teamlog``; the Docker image ships that file as
``teamlog_core.py``). It appends only onto the current head (compare-and-swap
on ``prev`` under the commit_counter lock), so two concurrent changes of the
same thing cannot both land, and it keeps the users table in step with what
the log says (role, removal). The replayed state is cached per process and
checked against the stored head before every use.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import weakref
from dataclasses import dataclass
from typing import Optional

import sezam_sync_core

from . import authority, whole
from .errors import TEAM_LOG_HEAD_MOVED, TEAM_LOG_REFUSED, TEAM_LOG_UNREADABLE, ApiError

try:
    from sezam import teamlog as core
except ImportError:  # the Docker image ships only server/ and web/
    from . import teamlog_core as core  # type: ignore[no-redef]

TeamState = core.TeamState
TeamLogError = core.TeamLogError

logger = logging.getLogger(__name__)

MAX_RECORDS_PER_APPEND = 1000
# R13 i10: the admin may put a log back onto none at all in one request, so that
# _refuse_restored_founder sees the admin it ends with (a first part of it ends
# before the handover). The request body's limit holds as well.
MAX_RECORDS_PER_WHOLE_RESTORE = 20_000
# Review 8bc70f7 M6: a member signs nothing but its own member.keys, yet it
# could make every push wait on the replay of 1000 records under the lock.
MAX_RECORDS_FROM_MEMBER = 4
MAX_BODY_CHARS = 4096
# TL7 (docs/DESIGN_TEAM_LOG.md §10): one admin per organisation
# (sezam.teamlog.admin_policy_refusal, the same rule every client applies).

@dataclass(frozen=True)
class _Replayed:
    state: TeamState
    # The seq of each author's last org.recovery record, gathered by the
    # same replay: /api/org-recovery/status and /blob (anyone may ask) read
    # the whole log for it on every call before (review c78fd19).
    recovery_seq: dict
    # Authors of a record other than member.keys (a member signs only its
    # own): who signed anything as the admin (personal_tree.ever_admin
    # parsed each account's records under the push lock, review R17-R9s).
    admin_authors: frozenset = frozenset()


_cache_lock = threading.Lock()
_cache: Optional[_Replayed] = None
# Review c78fd19 (medium): every request that found the cache cold replayed
# the whole log at the same time (a cold start took 19-37 s); one replays,
# the others wait for it and take its result. One lock per event loop.
_replay_locks: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = (
    weakref.WeakKeyDictionary()
)


def _cached() -> Optional[_Replayed]:
    with _cache_lock:
        return _cache


def _remember(entry: _Replayed, stale: Optional[_Replayed]) -> None:
    """Cache ``entry`` unless another request cached a later head meanwhile.

    ``stale``: the cached entry the caller found not current (a restored
    server's shorter or other log). Review R17-R9s: the cache only went
    forward, so after a restore every request replayed the whole log again.
    """
    global _cache
    with _cache_lock:
        if _cache is None or _cache is stale or entry.state.head_seq >= _cache.state.head_seq:
            _cache = entry


def forget_cache() -> None:
    global _cache
    with _cache_lock:
        _cache = None


def _replay_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    with _cache_lock:
        lock = _replay_locks.get(loop)
        if lock is None:
            lock = _replay_locks[loop] = asyncio.Lock()
        return lock


async def _rows_after(cur, seq: int, limit: Optional[int] = None) -> list[dict]:
    await cur.execute(
        "SELECT seq, body, sig, hash FROM team_log WHERE seq > %s ORDER BY seq"
        + (" LIMIT %s" if limit is not None else ""),
        (seq, limit) if limit is not None else (seq,),
    )
    rows = sorted(await cur.fetchall(), key=lambda row: row[0])
    return [{"seq": int(r[0]), "body": r[1], "sig": r[2], "hash": r[3]} for r in rows]


async def _still_current(cur, entry: Optional[_Replayed]) -> Optional[_Replayed]:
    """``entry`` when this transaction sees the log it replayed, else None.

    The hash chain covers every earlier record: the same hash at the cached
    head means the same log up to there (also across databases).
    """
    if entry is None:
        return None
    await cur.execute("SELECT hash FROM team_log WHERE seq = %s", (entry.state.head_seq,))
    row = await cur.fetchone()
    return entry if row is not None and row[0] == entry.state.head_hash else None


async def _has_rows_after(cur, seq: int) -> bool:
    await cur.execute("SELECT seq FROM team_log WHERE seq > %s ORDER BY seq LIMIT 1", (seq,))
    return await cur.fetchone() is not None


async def _load(cur) -> Optional[_Replayed]:
    entry = await _still_current(cur, _cached())
    if entry is not None and not await _has_rows_after(cur, entry.state.head_seq):
        return entry
    async with _replay_lock():
        # Another request may have replayed while this one waited.
        cached = _cached()
        entry = await _still_current(cur, cached)
        stale = cached if entry is None else None
        rows = await _rows_after(cur, entry.state.head_seq if entry is not None else -1)
        if not rows:
            return entry
        # Review 1141a20 (R9-F): a cold cache replays the whole log, a
        # signature check per record; never on the event loop.
        try:
            entry = await asyncio.to_thread(_replay_stored, entry, rows)
        except _Unreadable as exc:
            logger.error("%s", exc)
            raise ApiError(503, TEAM_LOG_UNREADABLE, {
                "message": "the team log stored on this server does not replay; restore the server",
                "seq": exc.seq,
            }) from exc
        _remember(entry, stale)
        return entry


async def load_state(cur) -> Optional[TeamState]:
    """The replayed log, or None when this organisation has none yet.

    A stored log that does not replay is a broken server: refuse (503,
    team_log_unreadable) rather than decide anything from part of it. A log
    stored under older rules replays by them (the "v" of its records).
    """
    entry = await _load(cur)
    return entry.state if entry is not None else None


async def load_recovery_seqs(cur) -> tuple[Optional[TeamState], dict]:
    """The replayed log and the seq of each author's last org.recovery record."""
    entry = await _load(cur)
    return (entry.state, entry.recovery_seq) if entry is not None else (None, {})


async def rebuild_write_acl(cur) -> None:
    """write_acl again from the log's access.set records, before serving.

    A log put back after a loss may give write access to an account that is
    not in ``users`` yet: ``_apply_to_users`` cannot write its row (INSERT
    IGNORE, foreign key), and the member comes back later (POST /auth/rejoin).
    Only the log vouches for write access: no log, no row (one that does not
    replay is not served at all, whole.py).
    """
    await cur.execute("DELETE FROM write_acl")
    state = await load_state(cur)
    if state is None:
        return
    now = int(time.time() * 1000)
    for folder, access in sorted(state.access.items()):
        for user_id, level in sorted(access.items()):
            member = state.members.get(user_id)
            if level == "write" and member is not None and member.active:
                await cur.execute(
                    "INSERT IGNORE INTO write_acl (user_id, node_id, granted_at) VALUES (%s, %s, %s)",
                    (user_id, folder, now),
                )


async def admin_authors(cur) -> frozenset:
    """Every account that signed a record of the stored log as the admin."""
    entry = await _load(cur)
    return entry.admin_authors if entry is not None else frozenset()


def _replay_stored(entry: Optional[_Replayed], rows: list[dict]) -> _Replayed:
    records = [{"body": r["body"], "sig": r["sig"]} for r in rows]
    try:
        state = core.replay(records, entry.state if entry is not None else None)
    except TeamLogError as exc:
        raise _Unreadable(f"stored team log does not replay: {exc}", exc.seq) from exc
    recovery_seq = dict(entry.recovery_seq) if entry is not None else {}
    authors = set(entry.admin_authors) if entry is not None else set()
    for row, record in zip(rows, records):
        if core.record_hash(record) != row["hash"]:
            raise _Unreadable(f"stored team log hash mismatch at {row['seq']}", row["seq"])
        body = json.loads(row["body"])
        if body["type"] == "org.recovery":
            recovery_seq[body["author"]] = row["seq"]
        if body["type"] != "member.keys":
            authors.add(body["author"])
    return _Replayed(state, recovery_seq, frozenset(authors))


class _Unreadable(RuntimeError):
    def __init__(self, message: str, seq: Optional[int]):
        super().__init__(message)
        self.seq = seq


def _replay_batch(state: TeamState, records: list) -> tuple[TeamState, list[dict]]:
    """Replay an uploaded batch with one copy of ``state`` (review 1141a20, R9-F:
    a copy per record before), noting per record what the users table needs."""
    clean = [{"body": r.get("body"), "sig": r.get("sig")} for r in records]
    # Per record, from the core: seq, hash, admin, level, keys, admin_policy,
    # todays_rules (judged on the log before it) and readded (review 4acfdde
    # R11 #4: a readmit in one append is no removal for the member's share
    # links; R17-L: the same author's run only).
    return core.replay_batch(clean, state)


@dataclass(frozen=True)
class Prepared:
    """An uploaded batch parsed and replayed before the push lock (review
    8bc70f7 M6); under the lock it is reused while the head is the same (the
    hash chain covers every earlier record), else the head moved: 409."""
    head_seq: int
    head_hash: Optional[str]
    bodies: list
    current: TeamState
    steps: list
    before: TeamState  # the log the batch continues


async def _is_admin_here(cur, state: TeamState, user_id: str) -> bool:
    # S6: the genesis of an organisation an older server made names its members at once.
    return (await authority.team_admin(cur, user_id, state=state)
            or await authority.no_log_founder(cur, user_id, state=state))


async def _prepare(cur, records: list, user_id: str, *, restore: bool) -> Prepared:
    if not records:
        raise ApiError(400, TEAM_LOG_REFUSED, {"message": "no team log records"})
    state = await load_state(cur) or TeamState()
    whole = (restore and state.head_seq < 0 and len(records) > MAX_RECORDS_PER_APPEND
             and await _is_admin_here(cur, state, user_id))
    if len(records) > (MAX_RECORDS_PER_WHOLE_RESTORE if whole else MAX_RECORDS_PER_APPEND):
        raise ApiError(400, TEAM_LOG_REFUSED, {"message": "too many team log records"})
    # Review R17-R9s: a member's oversized batch is refused before its bodies
    # are parsed (all of them were, up to MAX_RECORDS_PER_APPEND of 4 KiB).
    if not restore and len(records) > MAX_RECORDS_FROM_MEMBER and not await _is_admin_here(cur, state, user_id):
        raise ApiError(400, TEAM_LOG_REFUSED, {"message": "too many team log records"})
    bodies = [_parse(r) for r in records]
    _check_head(state, bodies[0], "compare again" if restore else "build the change again")
    if not restore:
        if any(b.get("author") != user_id for b in bodies):
            raise ApiError(403, TEAM_LOG_REFUSED, {"message": "team log records must be your own"})
        # Review c78fd19 (medium): a log still at rules 1 took new records
        # under rules 1 too (a member could get a retired key back). Older
        # rules are for records stored earlier (replay, restore); a new one is today's.
        old = next((b for b in bodies if b.get("v") != core.FORMAT_VERSION), None)
        if old is not None:
            raise ApiError(400, TEAM_LOG_REFUSED, {
                "message": f"new team log records follow rules {core.FORMAT_VERSION}",
                "team_log_code": "rules_outdated", "seq": old.get("seq"),
            })
    current, steps = await _replayed(state, records, bodies)
    if restore:
        _refuse_rules_beyond_appends(bodies, steps)
    return Prepared(state.head_seq, state.head_hash, bodies, current, steps, state)


def _refuse_rules_beyond_appends(bodies: list[dict], steps: list[dict]) -> None:
    """INV-2 (review e443cbc H3): the log rules an append holds that a replay
    alone does not, held by a restore too.

    Every append holds the one-admin rule at its end, and an append is one
    author's under one rules version (an append takes today's rules only), so
    a history the main path wrote holds it wherever the author or the rules
    change; a restore checked only the final log and took admins on the way
    (a second admin, later removed by an account the uploader controls).
    One author's records need more than one append too (review e443cbc P2,
    found by the deep property run): one new identity per push, and an
    account's row holds one pair of keys, so an append ends somewhere between
    two member.keys, and between two records naming the same account with
    different keys (a made-up member re-added with new keys after the admin
    provisioned it again). The append may end anywhere in such a span: the
    log must pass the rule after one of its records.
    A record under older rules (stored before they tightened) replays under
    them; a restore takes it only where today's rules take it as well, else
    a log still at rules 1 took records today that no append takes."""
    for step in steps:
        if step["todays_rules"]:
            raise ApiError(400, TEAM_LOG_REFUSED, {
                "message": f"the restored team log: {step['todays_rules']}",
                "team_log_code": "rules_outdated", "seq": step["seq"],
            })
    for first, last in _append_ends(bodies):
        if all(steps[index]["admin_policy"] for index in range(first, last + 1)):
            seq = steps[last]["seq"]
            raise ApiError(400, TEAM_LOG_REFUSED, {
                "message": f"the restored team log has more than one admin after record {seq}",
                "seq": seq,
            })


def _append_ends(bodies: list[dict]) -> list[tuple[int, int]]:
    """Spans (first, last) of records the main path ends an append in, one of them at least."""
    spans: list[tuple[int, int]] = []
    rotated: Optional[int] = None  # the last member.keys of this author's records
    named: dict[str, tuple[int, tuple]] = {}  # account -> last record naming its keys
    for index, body in enumerate(bodies):
        if index and (body["author"], body["v"]) != (bodies[index - 1]["author"], bodies[index - 1]["v"]):
            spans.append((index - 1, index - 1))
            rotated, named = None, {}
        data = body["data"]
        if body["type"] == "member.keys":
            if rotated is not None:
                spans.append((rotated, index - 1))
            rotated = index
        if "signing_pk" in data and (user := data.get("user_id")) is not None:
            keys = (data["signing_pk"], data.get("encryption_pk"))
            if body["type"] == "member.add" and user in named and named[user][1] != keys:
                spans.append((named[user][0], index - 1))
            named[user] = (index, keys)
    spans.append((len(bodies) - 1, len(bodies) - 1))
    return spans


def _check_head(state: TeamState, first: dict, then: str) -> None:
    if first.get("prev") != state.head_hash or first.get("seq") != state.head_seq + 1:
        raise ApiError(409, TEAM_LOG_HEAD_MOVED, {
            "message": f"the team log moved on; pull it and {then}",
            "head_seq": state.head_seq, "head_hash": state.head_hash,
        })


async def _under_lock(cur, records: list, user_id: str, prepared: Optional[Prepared], *, restore: bool) -> Prepared:
    """``prepared`` (from before the lock) when the head is still the one it
    replayed onto, else the batch prepared now."""
    if prepared is None:
        return await _prepare(cur, records, user_id, restore=restore)
    state = await load_state(cur) or TeamState()
    if (state.head_seq, state.head_hash) != (prepared.head_seq, prepared.head_hash):
        _check_head(state, prepared.bodies[0], "compare again" if restore else "build the change again")
        return await _prepare(cur, records, user_id, restore=restore)  # same head after all
    return prepared


async def prepare_append(cur, records: list, user_id: str) -> Prepared:
    """Everything ``append`` checks without the users table, outside the push lock."""
    return await _prepare(cur, records, user_id, restore=False)


async def prepare_restore(cur, records: list, user_id: str) -> Prepared:
    """Everything ``restore`` checks without locking, outside the push lock: a
    refused restore never holds the lock."""
    prepared = await _prepare(cur, records, user_id, restore=True)
    uploader = await _user_row(cur, user_id, lock=False)
    await _refuse_revoked_authors(cur, prepared.bodies, prepared.before, prepared.current, uploader, user_id,
                                  lock=False)
    await _refuse_restored_founder(cur, prepared.bodies, prepared.before, prepared.current, uploader, user_id,
                                   lock=False)
    await _refuse_restored_keys(
        cur, prepared.before, prepared.bodies, prepared.steps, prepared.current,
        _uploader_team_admin(uploader, prepared.before, prepared.current, user_id), lock=False,
    )
    return prepared


async def _replayed(state: TeamState, records: list, bodies: list[dict]) -> tuple[TeamState, list[dict]]:
    try:
        return await asyncio.to_thread(_replay_batch, state, records)
    except TeamLogError as exc:
        raise ApiError(400, TEAM_LOG_REFUSED, {
            "message": str(exc), "team_log_code": exc.code, "seq": exc.seq,
        }) from exc


async def records_after(cur, since: int, limit: int = MAX_RECORDS_PER_APPEND) -> list[dict]:
    # Review R17-R9s: the page is limited in SQL, not after reading every row.
    rows = await _rows_after(cur, since, limit)
    return [{"body": r["body"], "sig": r["sig"]} for r in rows]


def _parse(record) -> dict:
    """Body of a record before replay (for the head check and authorship)."""
    if not isinstance(record, dict) or not isinstance(record.get("body"), str):
        raise ApiError(400, TEAM_LOG_REFUSED, {"message": "malformed team log record"})
    if len(record["body"]) > MAX_BODY_CHARS:
        raise ApiError(400, TEAM_LOG_REFUSED, {"message": "team log record too large"})
    try:
        return core.parse_body(record["body"])
    except TeamLogError as exc:
        raise ApiError(400, TEAM_LOG_REFUSED, {"message": str(exc), "team_log_code": exc.code}) from exc


async def _user_row(cur, user_id: str, *, lock: bool = True):
    await cur.execute(
        "SELECT status, is_admin, signing_pk, encryption_pk FROM users WHERE id = %s"
        + (" FOR UPDATE" if lock else ""),
        (user_id,),
    )
    return await cur.fetchone()


def _keys_match(row, data: dict) -> bool:
    return (
        row is not None and row[2] is not None and row[3] is not None
        and bytes(row[2]).hex() == data["signing_pk"]
        and bytes(row[3]).hex() == data["encryption_pk"]
    )


async def _check_against_users(
    cur, body: dict, pending_identity: Optional[tuple[str, str]], step: dict, *, history: bool = False,
) -> None:
    """The log never gives rights to a key the account does not sign in with.

    ``history`` (a restore, INV-2 review e443cbc H3): the same checks on
    records the main path took once, in their order, while ``_apply_to_users``
    replays their effects. Two things it cannot know then are left to later
    checks: the keys (the account may have rotated since:
    ``_refuse_restored_keys`` links them) and admin rights of a genesis
    (handed over since: ``_refuse_restored_founder``). An account with no
    row (a backup older than its registration, review 8595ec1 #1) comes back
    through POST /auth/rejoin, the founder too (R13 i10: they handed the role
    over and left, the database was lost, and the admin's reseed was refused
    for good)."""
    kind, data = body["type"], body["data"]
    # The seq tells the client which queued change it was (review 8595ec1 #2).
    refuse = lambda message: ApiError(400, TEAM_LOG_REFUSED, {  # noqa: E731
        "message": message, "seq": body.get("seq"),
    })
    if kind in ("member.add", "member.keys") and not history and not core.takes_a_key(data["encryption_pk"]):
        # The replay takes it (a log that holds one must open for the team), a new record does not.
        raise refuse(f"{kind}: this public key cannot be used, nothing can be sealed to it; invite the account again")
    if kind == "genesis":
        row = await _user_row(cur, data["user_id"])
        if not history and (row is None or row[0] != "active" or not row[1] or not _keys_match(row, data)):
            raise refuse("genesis must be signed by an active admin with the keys the server holds")
    elif kind == "member.add":
        row = await _user_row(cur, data["user_id"])
        if history and row is None:
            return
        if row is not None and row[0] == "revoked":
            # Review 1141a20 (R9-F): a removed member comes back only through
            # the log: the signed re-add makes the account active.
            await cur.execute("SELECT encrypted_keypair FROM users WHERE id = %s", (data["user_id"],))
            material = await cur.fetchone()
            if not (material and material[0]):
                raise refuse("member.add of a revoked account without key material: onboard it again")
        elif row is None or row[0] != "active":
            raise refuse("member.add must name an approved account with its current keys")
        if not history and not _keys_match(row, data):
            raise refuse("member.add must name an approved account with its current keys")
    elif kind == "member.keys" and not history:
        row = await _user_row(cur, data["user_id"])
        new = (data["signing_pk"], data["encryption_pk"])
        if not (_keys_match(row, data) or pending_identity == new):
            raise refuse("member.keys must carry the account's rotated keys")
    elif kind == "member.role" and data.get("role") == "admin":
        # Review 4acfdde R11 #5: the role went to an account with no users row,
        # or one that signs in with keys the log does not name (waiting for a
        # readmit): no device of it could sign, and the team froze.
        row = await _user_row(cur, data["user_id"])
        keys = step["keys"]
        if history:
            if row is not None and row[0] not in ("active", "revoked"):  # never approved
                raise refuse("member.role admin must name an approved account")
        elif row is None or row[0] != "active" or keys is None or not _keys_match(
            row, {"signing_pk": keys[0], "encryption_pk": keys[1]}
        ):
            raise refuse(
                "member.role admin must name an active account that signs in with the keys "
                "the team log names (readmit it first)"
            )


async def _apply_to_users(cur, body: dict, step: dict) -> None:
    """``step``: the log right after ``body`` (``_replay_batch``)."""
    kind, data = body["type"], body["data"]
    if kind in ("genesis", "member.add", "member.role"):
        user_id = data["user_id"]
        admin = 1 if step["admin"] else 0
        await cur.execute("SELECT is_admin FROM users WHERE id = %s", (user_id,))
        row = await cur.fetchone()
        if row is not None and int(row[0] or 0) != admin:
            # A demoted admin's tokens still say admin: they stop working.
            await cur.execute(
                "UPDATE users SET is_admin = %s, token_epoch = token_epoch + 1 WHERE id = %s",
                (admin, user_id),
            )
        if kind == "member.add":
            # A re-added member (removed earlier, so revoked) signs in again;
            # tokens from before the removal stay dead (token_epoch).
            await cur.execute(
                "UPDATE users SET status = 'active' WHERE id = %s AND status = 'revoked'", (user_id,)
            )
        if kind == "genesis":
            # Review 1141a20: an admin the founder left out of the log (key
            # not confirmed) kept is_admin and every admin endpoint. From the
            # genesis on, the log alone names the admin.
            await cur.execute("SELECT id FROM users WHERE is_admin = %s", (1,))
            for (other,) in await cur.fetchall():
                if other != user_id:
                    await cur.execute(
                        "UPDATE users SET is_admin = %s, token_epoch = token_epoch + 1 WHERE id = %s",
                        (0, other),
                    )
    elif kind == "member.remove":
        await cur.execute(
            "UPDATE users SET status = 'revoked', is_admin = %s, token_epoch = token_epoch + 1 "
            "WHERE id = %s",
            (0, data["user_id"]),
        )
        await cur.execute("DELETE FROM write_acl WHERE user_id = %s", (data["user_id"],))
        if not step["readded"]:
            await cur.execute("DELETE FROM shared_links WHERE created_by = %s", (data["user_id"],))
    elif kind == "access.set":
        # write_acl of a team folder is the log's access, not the envelopes'.
        await cur.execute(
            "DELETE FROM write_acl WHERE user_id = %s AND node_id = %s",
            (data["user_id"], data["folder"]),
        )
        if step["level"] == "write":
            await cur.execute(
                "INSERT IGNORE INTO write_acl (user_id, node_id, granted_at) VALUES (%s, %s, %s)",
                (data["user_id"], data["folder"], int(time.time() * 1000)),
            )


def _removals_of_unnamed(bodies: list[dict], before: TeamState, *, restore: bool) -> set[int]:
    """The indexes of each member.add that the next record, a member.remove,
    undoes, on keys that are no news: the ones the log names for that
    account, or core.removal_keys (R13 lost grant A: an admin removes a member
    whose records this log lost, or never had). The two give nobody anything,
    so what the users table says of the account, its keys first, is not asked:
    a wrong answer kept the removal out of the log. Alone the add is judged as
    any other; only a restore sent in parts may end on one whose keys nobody
    holds, and the next part removes the member."""
    named = {uid: (m.signing_pk, m.encryption_pk) for uid, m in before.members.items()}
    found = set()
    for index, body in enumerate(bodies):
        data = body["data"]
        if "signing_pk" not in data:
            continue
        member_id, keys = data["user_id"], (data["signing_pk"], data["encryption_pk"])
        nobodys = keys == tuple(core.removal_keys(member_id).values())
        after = bodies[index + 1] if index + 1 < len(bodies) else None
        undone = nobodys and restore if after is None else (
            after["type"] == "member.remove" and after["data"]["user_id"] == member_id)
        if body["type"] == "member.add" and undone and (nobodys or keys == named.get(member_id)):
            found.add(index)
        else:
            named[member_id] = keys
    return found


async def append(
    cur, records: list, user_id: str, *, pending_identity: Optional[tuple[str, str]] = None,
    prepared: Optional[Prepared] = None, stores_recovery_pk: Optional[str] = None,
) -> TeamState:
    """Append ``records`` (all by ``user_id``) onto the current head.

    ``stores_recovery_pk``: the recovery key whose blob the same request
    stores, already let through (recovery.check_recovery_blob).

    Must run in the caller's transaction after ``commit_counter`` is locked;
    ``prepared``: ``prepare_append`` of the same records before the lock.
    Raises ApiError: 409 team_log_head_moved when the head is not the one the
    first record builds on, 400 team_log_refused for any record the rules or
    the users table refuse, 403 for a record signed by someone else.
    """
    prepared = await _under_lock(cur, records, user_id, prepared, restore=False)
    bodies, current, steps = prepared.bodies, prepared.current, prepared.steps
    await _refuse_superseded_recovery(cur, bodies, restored=current, stores=stores_recovery_pk)
    now_ms = int(time.time() * 1000)
    unnamed = _removals_of_unnamed(bodies, prepared.before, restore=False)
    for index, (record, body, step) in enumerate(zip(records, bodies, steps)):
        if index not in unnamed:
            await _check_against_users(cur, body, pending_identity, step)
        await cur.execute(
            "INSERT INTO team_log (seq, prev, hash, body, sig, author, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (step["seq"], body["prev"], step["hash"], record["body"], record["sig"],
             user_id, now_ms),
        )
        await _apply_to_users(cur, body, step)
    if core.admin_policy_refusal(current):  # the clients refuse such a head too
        # The caller's transaction rolls the records and users changes back.
        raise ApiError(400, TEAM_LOG_REFUSED, {
            "message": "one admin per organisation for now: hand the role over in the same "
                       "append (member.role) instead of adding a second admin",
        })
    await whole.log_grew(cur, prepared.before, current)
    return current


async def _refuse_superseded_recovery(
    cur, bodies: list[dict], *, restored: Optional[TeamState] = None, uploader: Optional[str] = None,
    before: Optional[TeamState] = None, stores: Optional[str] = None,
) -> None:
    """Review c78fd19 R13-10 (operator 2026-11-20): an org.recovery record
    naming a key other than the one its admin's stored blob holds is older
    than that blob (every client stores before it names the key), yet as the
    newer log entry it became the current recovery and voided the newer
    shares. The desktop checks before its push; this closes the window
    between that check and the append. The blob creator's last record of the
    batch counts.

    A restore too (INV-2, review e443cbc H3: any member put back such a
    record of the admin, signed by a stolen key, and voided its shares).
    ``restored`` is the log the append or restore ends with: the record counts
    while it is still the current recovery there (teamlog.recovery_key: an
    active admin's). A batch that also removes or demotes its author voids no
    shares; the append refused it while the restore took it (R16-N3, nightly
    45604036980). The restore's uploader's own record stands where the blob
    is older (E5): after a backup, the log ``before`` the restore or an
    earlier record of the upload names the blob's key (every client stores,
    then names). Review c02cc47 R17-L: it stood for any blob, so a desktop's
    older setup, put back, voided the shares of a web setup the log never
    heard of."""
    if not any(b["type"] == "org.recovery" for b in bodies):
        return
    await cur.execute("SELECT 1 FROM org_recovery_blobs WHERE id = 1")
    if not await cur.fetchone():
        return
    # Locking read of an existing blob only (gap lock, see recovery.store):
    # a setup stored meanwhile is either seen here or ranked after this record.
    await cur.execute(
        "SELECT created_by, recovery_signing_pk FROM org_recovery_blobs WHERE id = 1 FOR UPDATE"
    )
    row = await cur.fetchone()
    if not row or row[1] is None:
        return
    user_id = row[0]
    named = [b for b in bodies if b["type"] == "org.recovery" and b["author"] == user_id]
    pk = named[-1]["data"].get("recovery_pk") if named else None
    if pk is None:
        return
    if restored is not None and core.recovery_key(restored, user_id) != pk:
        return
    if pk == stores:
        return  # the same request stores this key's blob
    blob_pk = bytes(row[1]).hex()
    if user_id == uploader and (
        (before is not None and core.recovery_key(before, user_id) == blob_pk)
        or any(b["data"].get("recovery_pk") == blob_pk for b in named[:-1])
        or await _log_named_recovery(cur, user_id, blob_pk)
    ):
        return
    if blob_pk != pk:
        raise ApiError(400, TEAM_LOG_REFUSED, {
            "message": "a newer org recovery was set up after this one (on the web or another "
                       "device); it is kept",
            "team_log_code": "org_recovery_superseded", "seq": named[-1]["seq"],
        })


async def _log_named_recovery(cur, user_id: str, pk: str) -> bool:
    """An org.recovery of ``user_id`` in this server's log names ``pk``.

    Manual stateful-deep 46956398816 (R19, E5): the backup was taken while
    the admin had handed the role over; the log no longer names a recovery
    of a former admin (recovery_key), though its record named the blob's
    key. The admin's later setup, put back, stood refused for good."""
    for row in await _rows_after(cur, -1):
        body = core.parse_body(row["body"])
        if body["type"] == "org.recovery" and body["author"] == user_id \
                and body["data"].get("recovery_pk") == pk:
            return True
    return False


def key_retired(state: Optional[TeamState], user_id: str, signing_pk: Optional[bytes]) -> bool:
    """The log rotated ``user_id`` away from ``signing_pk`` (capability run 294).

    Only after a restore (``_refuse_restored_keys``, rotations the server lost) does the account still sign
    in with such a key. Its holder (a lost or stolen device the rotation was
    for) may then send nothing but the rotation to the log's keys.
    """
    return bool(signing_pk) and core.signing_key_retired(state, user_id, bytes(signing_pk).hex())


def core_rule(op: str, **arguments):
    """A decision of the shared core (core/src/server.rs, review 11
    R11-P2-1c); the server only reads its tables for it."""
    out = json.loads(sezam_sync_core.call(op, json.dumps(arguments)))
    if "error" in out:
        raise ValueError(f"sync core {op}: {out['error']}")
    return out["ok"]


def restored_keys_refusal(member_id: str, before: TeamState, bodies: list[dict], steps: list[dict], row,
                          current: TeamState, *, locked: bool, uploader_team_admin: bool) -> Optional[str]:
    """INV-2 for ``member_id`` (``_refuse_restored_keys``): None, ``"keys"``
    or ``"admin_only"``, the core's. ``row``: its users row (status,
    is_admin, signing_pk, encryption_pk) or None.

    Review 12 N8: only the records about ``member_id`` go to the core (its
    own_rotations skips the rest); every body for every member made a
    restore of N records naming M members cost M x N under the push lock."""
    own = [(body, step) for body, step in zip(bodies, steps) if _about(body, member_id)]
    held = before.members.get(member_id)
    member = current.members[member_id]
    return core_rule(
        "server_restored_keys_refusal",
        member_id=member_id,
        before=None if held is None else {
            "signing_pk": held.signing_pk, "encryption_pk": held.encryption_pk,
            "admin": core.is_admin(before, member_id),
        },
        bodies=[body for body, _ in own],
        step_admin=[bool(step["admin"]) for _, step in own],
        account=None if row is None else {
            "active": row[0] == "active",
            "signing_pk": None if row[2] is None else bytes(row[2]).hex(),
            "encryption_pk": None if row[3] is None else bytes(row[3]).hex(),
        },
        current_keys=[member.signing_pk, member.encryption_pk],
        current_active=member.active,
        locked=locked,
        uploader_team_admin=uploader_team_admin,
    )


def _about(body: dict, member_id: str) -> bool:
    data = body.get("data")
    return isinstance(data, dict) and data.get("user_id") == member_id


def _named_members(bodies: list[dict]) -> list[str]:
    return sorted({
        b["data"]["user_id"] for b in bodies if b["type"] in ("genesis", "member.add", "member.keys")
        or b["type"] == "member.role" and b["data"].get("role") == "admin"
    })


def _uploader_team_admin(uploader, before: TeamState, current: TeamState, user_id: str) -> bool:
    # Review c78fd19 #2: any account put back a member.keys of any member to
    # keys the account does not sign in with (the run 277 exception), so a
    # thief of a member's identity key (no password) signed one to keys of its
    # own and took the member's place in the team. Such a rotation comes back
    # only from the admin; a member's device still puts back the rest (a lone
    # admin's org.recovery, review 8595ec1 #4).
    # INV-1: the log this server holds says who the admin is here; once the
    # server lost all of it, the signed log uploaded (capability run 453: a
    # users row older than the handover named the founder). The users row
    # only when no log names anyone (authority.admin_by). The core's rule
    # (core/src/server.rs uploader_team_admin, R11-P2-1c).
    sides = {}
    for side, state in (("before", before), ("current", current)):
        if state is not None:
            ((name, value),) = core.core_argument(state).items()
            sides[side + name.removeprefix("team")] = value
    return core_rule(
        "server_uploader_team_admin", user_id=user_id,
        uploader=None if uploader is None else {"active": uploader[0] == "active", "cached_admin": bool(uploader[1])},
        **sides,
    ) is True  # review 12: any other answer is not "the admin"


async def _refuse_restored_keys(
    cur, before: TeamState, bodies: list[dict], steps: list[dict], current: TeamState,
    uploader_team_admin: bool,
    *, lock: bool,
) -> None:
    """INV-2 (docs/ROOT_CAUSE_PLAN.md): every key a restored log gives a
    member it names is one the account signs in with, or one the member's own
    rotations link to it. Review 8bc70f7 H2 and capability run 385 (a forged
    genesis under the admin's id, then the admin removed, or re-added on its
    real keys) and the property test (the admin re-added a member on keys it
    holds) each gave a member keys no rotation of its own links to the account.

    Keys the member rotated to after the account's (capability run 277: a
    backup from before an identity rotation; the rotating device pushes the
    rotation's key material again) come back only from the team admin
    (review c78fd19 #2: a thief of the identity key signs such a rotation too).
    ``lock``: under the push lock, after the users table took the records."""
    # Review 8595ec1 #1: a member without a users row (the backup is older
    # than this registration) is no refusal; the account comes back under
    # this id with exactly these keys (POST /auth/rejoin). The rule is the
    # core's (core/src/server.rs restored_keys_refusal, R11-P2-1c).
    # A removal of a member the log did not name gives them no keys.
    unnamed = _removals_of_unnamed(bodies, before, restore=True)
    bodies, steps = ([v for i, v in enumerate(values) if i not in unnamed] for values in (bodies, steps))
    own: dict[str, tuple[list[dict], list[dict]]] = {}
    for body, step in zip(bodies, steps):
        data = body.get("data")
        if isinstance(data, dict) and isinstance(data.get("user_id"), str):
            group = own.setdefault(data["user_id"], ([], []))
            group[0].append(body)
            group[1].append(step)
    for member_id in _named_members(bodies):
        row = await _user_row(cur, member_id, lock=lock)
        refusal = restored_keys_refusal(member_id, before, *own.get(member_id, ([], [])), row, current,
                                        locked=lock, uploader_team_admin=uploader_team_admin)
        if refusal is None:
            continue
        if refusal == "admin_only":
            raise ApiError(403, TEAM_LOG_REFUSED, {
                "message": f"only the team admin puts back the key rotation of {member_id} "
                           "the server lost",
            })
        # "keys", or (review 12) a verdict the server does not know: refused.
        raise ApiError(400, TEAM_LOG_REFUSED, {
            "message": f"the restored team log gives {member_id} keys the account does not sign in with",
        })


def revoked_author_refusal(uploader, before: TeamState, current: TeamState, rows: dict, user_id: str,
                           revoked: list[str]) -> Optional[str]:
    """The core's answer (core/src/server.rs revoked_author_refusal): the
    revoked author whose records the restore refuses, or None. ``revoked``:
    the upload's authors whose users row is revoked here; ``rows``: the users
    row of each member ``current`` names, or None."""
    sides = {}
    for side, state in (("before", before), ("current", current)):
        if state is not None:
            ((name, value),) = core.core_argument(state).items()
            sides[side + name.removeprefix("team")] = value
    return core_rule(
        "server_revoked_author_refusal", user_id=user_id, revoked_authors=revoked,
        uploader=None if uploader is None else {"active": uploader[0] == "active", "cached_admin": bool(uploader[1])},
        rows={uid: None if row is None else {"status": row[0], "cached_admin": bool(row[1])}
              for uid, row in rows.items()},
        **sides,
    )


async def _refuse_revoked_authors(cur, bodies: list[dict], before: TeamState, current: TeamState, uploader,
                                  user_id: str, *, lock: bool) -> None:
    """INV-2 (R12 seed 79, capability run 895): records signed by an account
    this server holds as revoked come back only from the admin here. The main
    path refuses them, as their author cannot sign in; on a kept prefix no
    genesis is uploaded, so a member holding a revoked admin's identity key
    made itself the admin. Capability run 907: who the admin here is, the
    log this server holds says (INV-1), not a users row older than it.
    Capability run 1001: or the rows, when the restored log ends where they
    all are (the log lost from a handover on, the rows kept)."""
    revoked = []
    for author in sorted({b["author"] for b in bodies}):
        row = await _user_row(cur, author, lock=lock)
        if row is not None and row[0] == "revoked":
            revoked.append(author)
    if not revoked:
        return
    rows = {uid: await _user_row(cur, uid, lock=lock) for uid in sorted(current.members)}
    refused = revoked_author_refusal(uploader, before, current, rows, user_id, revoked)
    if refused is None:
        return
    # Review 12: an answer that names no revoked author is a refusal too.
    raise ApiError(403, TEAM_LOG_REFUSED, {
        "message": f"the restored team log carries records of {refused if refused in revoked else revoked[0]}, "
                   "an account revoked here; only the team admin puts them back",
    })


async def _refuse_restored_founder(
    cur, bodies: list[dict], before: TeamState, current: TeamState, uploader, user_id: str, *, lock: bool,
) -> None:
    """A restored genesis needs its founder to be an admin here, else the
    uploader must be an admin here and the restored log's last admin (the
    genesis check of an append). The founder's genesis keys are checked with
    every other key the upload gives a member (``_refuse_restored_keys``).
    A founder without an account is no way in for anyone (R13 i10): only that
    admin of the restored log, here on their own keys, puts it back."""
    genesis = next((b for b in bodies if b["type"] == "genesis"), None)
    if genesis is None:
        return
    founder = genesis["data"]["user_id"]
    row = await _user_row(cur, founder, lock=lock)
    if row is not None and row[0] == "active" and authority.admin_by(before, founder, bool(row[1])):
        return
    uploader_admin = (uploader is not None and uploader[0] == "active"
                      and authority.admin_by(before, user_id, bool(uploader[1])))
    if uploader_admin and core.is_admin(current, user_id):
        return
    raise ApiError(400, TEAM_LOG_REFUSED, {
        "message": "a restored genesis needs its founder (or the uploader as its last admin) "
                   "to be an admin here",
    })


def _signs_later(member_id: str, keys, bodies: list[dict], steps: list[dict]) -> bool:
    """A record of ``bodies`` signed by ``member_id`` while the log still gives it ``keys``."""
    for body, step in zip(bodies, steps):
        if body["author"] == member_id:
            return True
        if body["data"].get("user_id") == member_id and step["keys"] != keys:
            return False
    return False


async def _refuse_restored_admin_off_keys(
    cur, body: dict, step: dict, later: list[dict], later_steps: list[dict], user_id: str,
) -> None:
    """INV-2 (nightly run 45009540361): a record of a restore that makes a
    member the admin needs, as on an append, an account that signs in with
    the keys the log gives it then (review 4acfdde R11 #5).

    ``_check_against_users`` skips that check on history: the account may
    have rotated since (a backup older than the rotation). The member's own
    device is there when it uploads the log itself or signs a later record of
    it on those keys: on the main path it sends its rotation again first (a
    session that proves the log's key, dependencies.py) and the append takes
    the role. Otherwise the former admin handed the role to an account that
    no device of it could use, which no append would take."""
    if body["type"] not in ("genesis", "member.add", "member.role") or not step["admin"]:
        return
    member_id, keys = body["data"]["user_id"], step["keys"]
    row = await _user_row(cur, member_id)
    if keys is not None and _keys_match(row, {"signing_pk": keys[0], "encryption_pk": keys[1]}):
        return
    if member_id == user_id or _signs_later(member_id, keys, later, later_steps):
        return
    raise ApiError(400, TEAM_LOG_REFUSED, {
        "message": "a restored team log makes an account the admin on keys it does not sign in with "
                   "(it uploads the log itself, or sends its key rotation first)",
        "seq": body.get("seq"),
    })


async def restore(cur, records: list, user_id: str, *, prepared: Optional[Prepared] = None) -> TeamState:
    """Put back records this server lost (restored from a backup, moved).

    Review 1141a20 (R9-E): every device then reported a mismatch for good.
    A device that accepted the records uploads them again: any author's,
    as long as they continue the current head and replay (each record's own
    signature and the log's rules decide, as on every client). The users
    table still decides keys: every key the upload gives a member is the
    account's or linked to it by the member's own rotations, and a genesis
    needs its founder to be an admin here, or the uploader to be the admin
    the restored log ends with. INV-2: a restore takes nothing the main path
    would refuse (tests/test_inv2_restore_within_append.py). Same transaction and lock as ``append``;
    ``prepared``: ``prepare_restore`` of the same records before the lock.
    """
    prepared = await _under_lock(cur, records, user_id, prepared, restore=True)
    bodies, current, steps = prepared.bodies, prepared.current, prepared.steps
    uploader = await _user_row(cur, user_id)
    uploader_team_admin = _uploader_team_admin(uploader, prepared.before, current, user_id)
    await _refuse_revoked_authors(cur, bodies, prepared.before, current, uploader, user_id, lock=True)
    await _refuse_restored_founder(cur, bodies, prepared.before, current, uploader, user_id, lock=True)
    await _refuse_superseded_recovery(cur, bodies, restored=current, uploader=user_id, before=prepared.before)
    now_ms = int(time.time() * 1000)
    unnamed = _removals_of_unnamed(bodies, prepared.before, restore=True)
    for index, (record, body, step) in enumerate(zip(records, bodies, steps)):
        if index not in unnamed:
            await _check_against_users(cur, body, None, step, history=True)
        await _refuse_restored_admin_off_keys(cur, body, step, bodies[index + 1:], steps[index + 1:], user_id)
        await cur.execute(
            "INSERT INTO team_log (seq, prev, hash, body, sig, author, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (step["seq"], body["prev"], step["hash"], record["body"], record["sig"],
             body["author"], now_ms),
        )
        await _apply_to_users(cur, body, step)
    await _refuse_restored_keys(cur, prepared.before, bodies, steps, current, uploader_team_admin, lock=True)
    await whole.log_grew(cur, prepared.before, current)
    return current  # one admin at the end: _refuse_rules_beyond_appends


# ── Pushes once the organisation has a log (design §4.3.4–6, §5) ─────────

# The push rule (sealing) of the same core: core/src/authority.rs write_refusal.
write_refusal = core.write_refusal


ANOTHER_ACCOUNT_NEEDS_ACCESS_SET = "team log: another account gets a key only with an access.set"


def envelope_refusal(
    state: TeamState, user_id: str, target_id: str, dek_id: str,
    folder: Optional[str], level: Optional[str],
) -> Optional[str]:
    """A live envelope giving ``target_id`` the key ``dek_id`` (§4.3.5).

    Review c78fd19 R13-10: with a log, another account gets a key only by an
    ``access.set`` (§9); every client ignores another account's envelope on a
    key the log does not know, yet the server took it and its write_acl.
    Review 12 of d70aba5 (part 3): no re-seal of a grant from before the log.
    """
    found = state.dek_index.get(dek_id)
    if found is None:
        if folder is not None and folder in state.folders:
            return "envelope for a key the team log does not know"
        if target_id != user_id:
            return ANOTHER_ACCOUNT_NEEDS_ACCESS_SET
        if not core.is_admin(state, user_id):
            return "envelope for a key the team log does not know"
        return None
    key_folder, _ = found
    # Review 8bc70f7 M1: a handover sends the former admin's envelopes for the
    # new admin in the request of its member.role records, so the log already
    # names the sender a former admin of that key (core.envelope_valid).
    handed_over = user_id in state.former_admins.get(key_folder, ()) and core.is_admin(state, target_id)
    # A person with new keys seals to them what he may hold (Q8); so also in
    # a folder that waits for its next key, which only somebody else's removal
    # made old: he learns nothing by it, and it lets nobody else in.
    if user_id != target_id:
        if not core.is_admin(state, user_id) and not handed_over:
            return "team log: only an admin seals a team key"
        if not core.may_seal(state, key_folder):
            return "folder waits for a re-key"
    if not core.may_hold_key(state, target_id, dek_id):
        return "team log gives this account no access to the key"
    granted = state.access.get(key_folder, {}).get(target_id)
    if granted is not None and granted != level:
        return "envelope access differs from the team log"
    return None


def reserved_refusal(state: TeamState, user_id: str, obj_id: str, stored_type: str) -> Optional[str]:
    """A new object under an id the log announced (review 1141a20, R9-F).

    ``folder.key`` names its folder and key before their objects arrive; a
    member who pushed one of those ids first owned the team folder or key.
    Only an admin or the record's author creates it, and only as that type.
    """
    if obj_id in state.folders:
        expected, author = "node", state.folders[obj_id][0][1]
    elif obj_id in state.dek_index:
        folder, gen = state.dek_index[obj_id]
        expected, author = "dek", state.folders[folder][gen][1]
    else:
        return None
    if stored_type != expected:
        return f"team log reserves this id for a {expected}"
    if user_id != author and not core.is_admin(state, user_id):
        return "team log reserves this id for its admin"
    return None


def is_team_key(state: Optional[TeamState], dek_id: Optional[str], folder: Optional[str]) -> bool:
    return state is not None and (dek_id in state.dek_index or folder in state.folders)


def head(state: Optional[TeamState]) -> Optional[dict]:
    if state is None:
        return None
    return {"seq": state.head_seq, "hash": state.head_hash, "genesis_hash": state.genesis_hash}
