"""Plan WP6 (deep run d11, saq1): a key this device does not hold is a named wait.

DEKManager.unlock_dek raises dek.KeyUnavailable(key, holders) when nothing
here opens a key: no row of it, no envelope or archive that opens it, and
nothing kept in key_store (plan WP2). Before, it was a bare KeyError
('DEK not found') that the rebase of a refused member re-key did not catch:
every push of the device raised and nothing of it went out until another
device's user ran a full resync by hand.

Every sync-path caller maps it to ONE pending state,
``waits_for_key_held_elsewhere``, that names the way out from the confirmed
team log: the device of this account, or the member, who holds the key
syncs (the device that made it sends it again; its full resync does when
the server lost it). The rebase's own wait for a key the log names
(R16-Z SM26c, team_log_state.rekey_waiting_for_log_key) is the same
decision (rekey_wait).

Nothing here opens a key or decides authority; the holders are only what
the log says, the wait only tells. No server data is read.
"""

from __future__ import annotations

from typing import Optional

# {source: {key: {"holders": [user_id, ...], "ids": [object id, ...]}}}: the
# waits the last pass of each sync-path caller found (source 'rekey': the
# rebase of the pending batch; 'reseal': this device's unsent items).
KEY_WAITS_META = "keys_held_elsewhere"
STATE = "waits_for_key_held_elsewhere"


def holders_of(team, key: str) -> tuple[str, ...]:
    """Who may hold ``key`` by the confirmed log (not who received it): its
    author first while the log names the author active, then each active
    member the log lets hold it. Empty when the log does not name it. A
    removed member is never named: its device cannot sync with the team."""
    if team is None or key not in getattr(team, "dek_index", {}):
        return ()
    from .. import teamlog

    def active(user_id: str) -> bool:
        member = team.members.get(user_id)
        return member is not None and member.active

    folder = team.dek_index[key][0]
    out = [author for dek_id, author in team.folders.get(folder, []) if dek_id == key and active(author)]
    for user_id in sorted(team.members):
        # The core's may_hold_key already refuses a removed member.
        if user_id not in out and teamlog.may_hold_key(team, user_id, key):
            out.append(user_id)
    return tuple(out)


def way_out(key: str, holders, own_user: Optional[str]) -> str:
    """The way out the state names: sync device X / member Y."""
    others = [h for h in holders if h != own_user]
    parts = []
    if own_user in holders:
        parts.append(
            "sync this account's other device that holds it ('sezam push' there, "
            "'sezam pull --full-resync' if it asks for one)"
        )
    if others:
        parts.append(f"member(s) {', '.join(others)} may hold it (the team log lets them) and sync "
                     "('sezam push' on their device)")
    if not parts:
        parts.append("no device the team log names holds it: ask the team's admin to re-key the folder")
    return f"Key {key}: " + "; or ".join(parts) + ". The next sync here goes on with it."


def wait_of(exc, own_user: Optional[str], what: str) -> dict:
    """The wait a caller records for a KeyUnavailable ``exc``."""
    holders = list(exc.holders)
    return {
        "dek_id": exc.key, "holders": holders,
        "message": f"{what} waits for key {exc.key}, which this device does not hold. "
        + way_out(exc.key, holders, own_user),
    }


def note(db, source: str, waits: dict[str, dict]) -> None:
    """Replace ``source``'s waits ({key: {"holders", ...}}). The caller holds
    the transaction, under the sync lock of its push, pull or resync; a hint
    for 'status', recomputed by each pass (no new lock site)."""
    every = db.get_meta_json(KEY_WAITS_META) or {}
    now = {**every, source: waits} if waits else {k: v for k, v in every.items() if k != source}
    if now != every:
        if now:
            db.set_meta_json(KEY_WAITS_META, now)
        else:
            db.execute("DELETE FROM vault_meta WHERE key = ?", (KEY_WAITS_META,))


def for_batch(exc, batch: dict) -> dict[str, dict]:
    """The rebase's record of a KeyUnavailable ``exc``, for this batch only."""
    return {exc.key: {"holders": list(exc.holders), "batch": _batch_id(batch)}}


def add(waits: dict[str, dict], exc, object_id: str) -> None:
    """The reseal's record: ``object_id`` waits for the key ``exc`` names."""
    waits.setdefault(exc.key, {"holders": list(exc.holders), "ids": []})["ids"].append(object_id)


def _batch_id(batch: dict) -> list[str]:
    return sorted((batch.get("dek_map") or {}).values())


def rekey_wait(db, team, batch: dict, own_user: Optional[str] = None) -> Optional[dict]:
    """The one decision whether the pending re-key batch waits for a key
    held elsewhere, or None: a folder of it the log moved on to a key this
    device does not hold (R16-Z SM26c), or a key its rebase found missing
    (KeyUnavailable, recorded by the rebase)."""
    if not batch or batch.get("identity_rotation"):
        return None
    from .team_log_state import rekey_waiting_for_log_key

    own_user = own_user or db.get_meta("user_id")
    found = rekey_waiting_for_log_key(db, team, batch) if team is not None else None
    if found is not None:
        holders = list(holders_of(team, found["dek_id"]))
        return {**found, "holders": holders, "source": "rekey",
                "message": found["message"] + " " + way_out(found["dek_id"], holders, own_user)}
    for key, wait in ((db.get_meta_json(KEY_WAITS_META) or {}).get("rekey") or {}).items():
        if wait.get("batch") == _batch_id(batch) and not _arrived(db, team, key):
            holders = list(wait.get("holders") or [])
            return {"folder": None, "dek_id": key, "holders": holders, "source": "rekey", "message": (
                f"The pending re-key waits for key {key}, which this device does not hold. "
                + way_out(key, holders, own_user))}
    return None


def _arrived(db, team, key: str) -> bool:
    """The key is here: a row of it, or a kept copy unlock_dek would open
    (review 1 N2: a quarantined or inert key_store row opens nothing, so the
    wait goes on; counted, _rekey_batch_conflict raised again)."""
    if db.fetchone("SELECT 1 FROM deks WHERE id = ?", (key,)) is not None:
        return True
    from .key_store import may_open_held

    return may_open_held(db, key, team, db.get_meta("user_id") or "")


def waiting(db, team, batch: dict) -> list[dict]:
    """Every wait for a key held elsewhere, for pending_states and the
    state machine's settle: [{"dek_id", "holders", "source", "message"}]."""
    own_user = db.get_meta("user_id")
    out = []
    found = rekey_wait(db, team, batch, own_user)
    if found is not None:
        out.append(found)
    for key, wait in ((db.get_meta_json(KEY_WAITS_META) or {}).get("reseal") or {}).items():
        if not _arrived(db, team, key) and all(w["dek_id"] != key for w in out):
            holders = list(wait.get("holders") or [])
            out.append({"dek_id": key, "holders": holders, "source": "reseal", "message": (
                f"{len(wait.get('ids') or [])} unsent change(s) wait for key {key}, which this device "
                "does not hold. " + way_out(key, holders, own_user))})
    return out
