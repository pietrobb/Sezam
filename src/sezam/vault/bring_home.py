"""After a re-key landed: copies left on the replaced key elsewhere come home.

R13 r2-launder, plan D4 (2) and D5. A forged move that a new device of the
admin signed leaves items of team folder F inside another team folder, sealed
with F's key (misplaced.py). The re-key of F seals what is in F and nothing
else: it is one atomic batch, and one object the server refuses would keep the
member being removed in F for good. What is still under F's replaced key
elsewhere is therefore sent here afterwards, each folder or item in a request
of its own, a folder before what is in it, sealed with F's key of now.

Nothing is written into the vault first: a refused object leaves no queued
write and no conflict (an open conflict would stop the next re-key). What the
server took comes back with the pull right after. A refusal, or any error
while one object is judged or sealed, is about that object alone: it is
logged, the object stays where it is, and later syncs try it again.
"""

from __future__ import annotations

from typing import Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import BlobKind, encrypt
from ..models import ulid_to_bytes
from . import outbox
from .misplaced import OTHER_KEY_WRITES_META, header_key, opens_whole, row_of
from .reseal_plan import confirmed_team
from .schema import row_payload, row_payload_hash
from .sealed import open_sealed
from .sync_common import ServerError, logger
from .sync_writers import REFUSED_COPIES_META
from .team_log_state import team_folder_at_or_above

# id -> how often the server or this device refused it: tried after the others.
HOME_TRIES_META = "refused_ways_home"
# One sync ends when this many came home, or this many were refused.
MAX_HOME, MAX_REFUSED = 100, 10


def _strays(db, team) -> dict[str, dict]:
    """id -> {type, place, row}: the live copies under a replaced key of a
    team folder, below another team folder: held here with no unsent change,
    or refused at a pull and kept (OTHER_KEY_WRITES_META). A kept one already
    below its own folder still needs the key of now."""
    replaced = {gen[0] for gens in team.folders.values() for gen in gens[:-1]}
    found: dict[str, dict] = {}
    if not replaced:
        return found
    for kind, table, parent, columns in (("node", "nodes", "parent_id", "encrypted_meta"),
                                         ("entry", "entries", "node_id", "encrypted_meta, encrypted_data")):
        for object_id, place, key in db.fetchall(
            f"SELECT id, {parent}, CAST(substr(encrypted_meta, 4, 26) AS TEXT) FROM {table} t "
            f"WHERE is_deleted = 0 AND NOT {outbox.queued('t')}"
        ):
            if key not in replaced:
                continue
            above = team_folder_at_or_above(db, team, place)
            # In no team folder: this account's own tree, its own move.
            if above is not None and above != team.dek_index[key][0]:
                found[object_id] = {"type": kind, "place": place, "row": dict(db.fetchone(
                    f"SELECT id, version, {columns} FROM {table} WHERE id = ?", (object_id,)))}
    kept = db.get_meta_json(OTHER_KEY_WRITES_META) or {}
    for object_id, obj in kept.items():
        place, walked = obj.get("parent_ref"), set()
        while place in kept and place not in walked:
            walked.add(place)
            place = kept[place].get("parent_ref")
        row = row_of(obj, "")
        if (header_key(row["encrypted_meta"]) in replaced
                and team_folder_at_or_above(db, team, place) is not None
                and not db.fetchone("SELECT 1 FROM nodes WHERE id = ? UNION ALL SELECT 1 FROM entries WHERE id = ?",
                                    (object_id, object_id))):
            found[object_id] = {"type": obj["object_type"], "place": obj.get("parent_ref"), "row": row}
    return found


def _sealed_home(client, team, stray: dict, came: set[str]) -> Optional[dict]:
    """The signed object that puts ``stray`` below its key's folder; None: it
    does not open whole. Whether it fits there the server says."""
    db, dek_mgr, row = client._db, client._dek_mgr, stray["row"]
    key = header_key(row["encrypted_meta"])
    folder = team.dek_index[key][0]
    if not opens_whole(dek_mgr, row, key):
        return None
    current = teamlog.current_key(team, folder)
    parts = [("encrypted_meta", BlobKind.NODE_META)] if stray["type"] == "node" else [
        ("encrypted_meta", BlobKind.ENTRY_META), ("encrypted_data", BlobKind.ENTRY_DATA)]
    # The server may hold a newer copy, refused here: the write goes above that one.
    base = [row["version"], row_payload_hash(row["encrypted_meta"], row.get("encrypted_data"))]
    refused = (db.get_meta_json(REFUSED_COPIES_META) or {}).get(row["id"])
    if refused and refused[0] > base[0]:
        base = refused
    sealed = {column: encrypt(
        open_sealed(row[column], dek_mgr.unlock_dek(key), row["id"], row["version"], kind, deleted=False)[0],
        dek_mgr.unlock_dek(current), ulid_to_bytes(current), ulid_to_bytes(row["id"]),
        version=base[0] + 1, blob_kind=kind) for column, kind in parts}
    place = stray["place"]
    if place not in came and team_folder_at_or_above(db, team, place) != folder:
        place = folder
    return {
        **client._make_sync_object(
            row["id"], stray["type"], row_payload(sealed["encrypted_meta"], sealed.get("encrypted_data")),
            parent_ref=place, version=base[0] + 1),
        "base_version": base[0], "base_payload_hash": base[1],
    }


def _one_pass(client, team, came: set[str], left: dict[bool, int]) -> bool:
    """Send what may go now, a folder before what is in it; whether the server
    took any. ``left``: how many it may still take (True) or refuse (False)."""
    db = client._db
    strays, tries = _strays(db, team), db.get_meta_json(HOME_TRIES_META) or {}
    tries = {object_id: tries[object_id] for object_id in tries if object_id in strays}
    # What is in a folder refused before goes without it.
    waits = {i: stray["place"] for i, stray in strays.items()
             if stray["place"] in strays and stray["place"] not in tries}
    order = sorted(strays, key=lambda i: (tries.get(i, 0), i))
    todo = [i for i in order if i not in waits]
    landed = False
    for object_id in todo:
        if not (left[True] and left[False]):
            break
        error, stop = "it does not open here", False
        try:
            obj = _sealed_home(client, team, strays[object_id], came)
            if obj is not None:
                resp = client._request("POST", "/api/sync", {
                    "objects": [obj], "atomic_batch": False, "key_epoch": int(db.get_meta("key_epoch") or "0"),
                }, auth=True) or {}
                taken = object_id in {done.get("id") for done in resp.get("accepted") or []}
                error = None if taken else str(resp.get("conflicts"))
        except (CryptoError, KeyError, ValueError, TypeError, AttributeError, RuntimeError) as exc:
            error = str(exc) or repr(exc)  # RecursionError and the server's answers too
            stop = isinstance(exc, ServerError) and (exc.status >= 500 or exc.status in (401, 429))
        left[error is None] -= 1
        if error is None:
            landed = True
            came.add(object_id)
            logger.warning("%s, sealed with the key of another folder than the one it was in, is back there", object_id)
        else:
            tries[object_id] = tries.get(object_id, 0) + 1
            logger.warning("%s, sealed with another folder's replaced key, stays where it is: %s", object_id, error)
        if stop:  # not about this object alone, as far as known: the rest with the next sync
            break
        todo += [i for i in order if waits.get(i) == object_id]
    db.set_meta_json(HOME_TRIES_META, tries)
    return landed


def bring_home(client) -> set[str]:
    """At the end of a push: the ids that came home."""
    db = client._db
    came: set[str] = set()
    left = {True: MAX_HOME, False: MAX_REFUSED}
    try:
        while True:
            team = confirmed_team(db)
            # Who re-keys brings home: an admin whose log is confirmed.
            if (team is None or not client.team_log_trusted() or not teamlog.is_admin(team, client._user_id)
                    or not _one_pass(client, team, came, left)):
                return came
            client.pull()
    except (RuntimeError, OSError) as exc:
        logger.warning("What is still under a replaced key elsewhere waits for the next sync: %s", exc)
        return came
