"""The second look at open questions, at the end of a pull (package 3.2).

The pull decides by number, hash, folder and delete mark (the shared core,
pull::decide). Two of its questions are none once both texts are open: the
server's copy says the same as mine (it has arrived), or the same as the copy
mine was made on (only its key or number is new: mine is built on it and goes
out). Such a question goes; old ones too. This never asks anything, and never
answers a question about the copy the change is built on already (the stored
re-key asks those on purpose, sync_held_edits.py).
"""

from __future__ import annotations

import json
from typing import Optional

from . import outbox, pending_states, queued_base
from .misplaced import header_key
from .own_text import NOT_OPENED, open_row, opened, unsent_row
from .reseal_plan import confirmed_team
from .sync_common import logger
from .sync_writers import REFUSED_COPIES_META

_HELD_BACK = (pending_states.KEY_CHANGE_HELD_META, pending_states.RETIRED_KEY_HELD_META)


def answer_what_says_the_same(client) -> None:
    """In the pull's transaction, once every key it brought is kept."""
    db, dek_mgr = client._db, client._dek_mgr
    asked = [] if dek_mgr is None else db.fetchall(
        f"SELECT * FROM sync_conflicts c WHERE {outbox.pending('write', 'c.object_id')}")
    if not asked:
        return
    team = confirmed_team(db)
    batch = pending_states.rekey_batch(db).get("object_ids") or []
    # The number of the newest copy of each this device did not take.
    not_taken = {i: copy[0] for i, copy in (db.get_meta_json(REFUSED_COPIES_META) or {}).items()}
    for held in _HELD_BACK:
        for object_id, obj in (db.get_meta_json(held) or {}).items():
            not_taken[object_id] = max(not_taken.get(object_id) or 0, obj.get("version") or 0)
    two_versions = {e["id"] for e in client._equivocations}
    for question in asked:
        object_id = question["object_id"]
        row = unsent_row(db, object_id)
        base = None if row is None else (row["base_version"], row["base_hash"])
        if (row is None or object_id in batch or object_id in two_versions
                or (not_taken.get(object_id) or 0) >= question["server_version"]
                or base == (question["server_version"], question["server_payload_hash"])):
            continue
        theirs = _opened(dek_mgr, question)
        if not theirs:
            continue
        if _same(theirs, row, opened(dek_mgr, object_id, row)):
            logger.info("The server's copy %s of %s says what was typed here: it has arrived",
                        question["server_version"], object_id)
            # A number of mine that this copy has was never a write the server took.
            db.execute("DELETE FROM object_sent_version WHERE object_id = ? AND version = ? AND payload_hash <> ?",
                       (object_id, question["server_version"], question["server_payload_hash"]))
            client._take_theirs(question)
            continue
        made_from = queued_base.made_from(db, object_id, base)
        if made_from is None or made_from.get("hung"):
            continue  # which copy, or which folder, it was made in is not known
        before = opened(dek_mgr, object_id, made_from)
        if _same(theirs, made_from, before) and _one_area(db, team, before.dek_id, theirs["key"]):
            logger.info("The server's copy %s of %s says what the change here was made on: the change goes above it",
                        question["server_version"], object_id)
            client._keep_mine(question)


def _opened(dek_mgr, question) -> Optional[dict]:
    """The server's copy, opened the usual way: it is no text of mine."""
    meta, data = queued_base.blobs(question["object_type"], bytes(question["server_payload"]))
    row = {"meta": meta, "data": data, "version": question["server_version"],
           "parent": question["server_parent_ref"], "is_deleted": question["server_is_deleted"]}
    key = header_key(meta)
    try:
        return key and {**row, "key": key, "text": open_row(question["object_id"], row, dek_mgr.unlock_dek(key))}
    except NOT_OPENED:
        return None


def _same(theirs: dict, row, mine) -> bool:
    """The whole opened content, the folder and the delete mark are equal."""
    return mine is not None and (theirs["parent"] or None, bool(theirs["is_deleted"])) == (
        row["parent"] or None, bool(row["is_deleted"])) and _content(theirs["text"]) == _content(mine.text)


def _content(text: dict) -> list:
    """Also what this program does not know in it; not the order it was written in."""
    try:
        return [json.dumps(json.loads(text[kind]), sort_keys=True) for kind in sorted(text)]
    except (ValueError, RecursionError):
        return sorted(text.items())


def _one_area(db, team, old: str, new: str) -> bool:
    """Both keys are of one shared folder, or both my own private ones: a copy
    for other readers is never taken for the one a change was made on."""
    was, now = ((None if team is None else team.dek_index.get(key)) for key in (old, new))
    if was is None and now is None:
        return not {old, new} & set(db.get_meta_json("foreign_dek_ids") or [])
    return was is not None and now is not None and was[0] == now[0]
