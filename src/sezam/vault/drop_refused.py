"""Dropping a change the server refuses below a copy the pulls refused
(web-p7 review 7 B2, OPERATOR RULE).

Alice may write Fin, not Ops. Carol, with the server, forges the move of
Alice's folder S2 into Ops (and maybe x2 under Ops's key). The desktop's pull
refuses both and keeps S2 in Fin. Alice's edit of x2 is refused by the server
on every push, and so is S2 put back ('--keep local'): leaving Ops needs
write access there (core move_refusal). Nothing ended that: '--keep server'
raised, the conflict vanished after '--keep local', and the full resync
queued S2 again and left x2 showing her unsent edit.

Now '--keep server' drops the change and every folder '--keep local' put back
for it, after saving the vault to a file (as the full resync does, rule b),
and the full resync goes back the same way. Each row becomes the copy this
device held when its write was queued (queued_base.py): the server's copy it
took or its own one the server confirmed. A copy the pulls refused is never
taken; nothing is sent; the device holds what it held before the change.
"""

from __future__ import annotations

import base64

from . import outbox, queued_base
from .rekey_trash import BELOW_REFUSED_CONFLICTS_META, _refused_folder_held_above


def drop_change(client, object_id: str, noted: dict, base) -> str:
    """``conflicts resolve OBJECT --keep server`` of a change below a refused
    copy (noted: its note; base: its row's base_version and base_hash): the
    file the vault was saved to first."""
    from .snapshots import unsent_copy_path
    from .sync_writers import BELOW_REFUSED_WRITES_META

    db = client._db
    node = noted["object_type"] == "node"
    table = "nodes" if node else "entries"
    created = base["base_version"] is None  # never on the server
    targets = [object_id] + [f for f in noted.get("kept") or () if outbox.has_write(db, f)]
    held = {t: None if created and t == object_id else queued_base.copy_of(db, t) for t in targets}
    copy = (db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}).get(object_id) or {}
    # Before review 7: the server's copy held back below the folder, when it
    # is the one the change was made on (the folder alone refused).
    taken = [copy.get("version"), copy.get("payload_hash")] == [base["base_version"], base["base_hash"]]
    missing = [t for t in targets if held[t] is None and not (t == object_id and (created or taken))]
    if missing:
        raise RuntimeError(
            f"The copy {', '.join(missing)} was made on is not held on this device (queued by an older "
            "Sezam). 'sezam sync --full-resync' saves your changes to a file and keeps the copies held."
        )
    saved = unsent_copy_path(db)
    db.backup(saved)
    with db.transaction(immediate=True):
        for target in targets:
            if held[target] is not None:
                queued_base.put_back(db, target, held[target])
        if created:  # the new folder or item is dropped here (it never reached the server)
            outbox.drop_write(db, object_id)
            db.execute(f"UPDATE {table} SET is_deleted = 1 WHERE id = ?", (object_id,))
        elif held[object_id] is None:
            outbox.drop_write(db, object_id)
            db.execute("PRAGMA defer_foreign_keys = ON")
            db.execute(f"UPDATE {table} SET version = 0 WHERE id = ?", (object_id,))
            (client._apply_node if node else client._apply_entry)(
                object_id, copy.get("parent_ref"), base64.b64decode(copy["payload"]), copy["version"],
                copy.get("is_deleted") or 0,
            )
            client._resolve_entry_deks()
            client._detach_orphan_deks()
            client._reattach_orphans()
        left = db.get_meta_json(BELOW_REFUSED_CONFLICTS_META) or {}
        left.pop(object_id, None)
        db.set_meta_json(BELOW_REFUSED_CONFLICTS_META, left)
    for target in targets:
        client._push_cache.pop(target, None)
    return str(saved)


def put_back_for_resync(client) -> list[str]:
    """Before a full resync's judgement, after its copy of the vault is
    saved: every queued change below a copy the pulls refused, or of a copy
    of its own they refused (a folder '--keep local' put back among them),
    goes back to the copy held when it was queued. The resync drops the
    queue all the same (rule b); before, such a row stayed as the change: a
    folder of this device's own went out again over the refused copy, which
    the server refused for good to a member who may not write where it is,
    and an item showed an edit no device would ever get. A new folder or
    item, or one queued by an older Sezam, is left to the resync as before.
    The ids put back. Each is then judged as any row the resync holds: this
    device's own confirmed copy (put_back restores that it sent it) stays
    as R16-N8 keeps it, not queued where the log refuses it the move back."""
    from .sync_writers import REFUSED_COPIES_META

    db = client._db
    refused = set(db.get_meta_json(REFUSED_COPIES_META) or {})
    noted = set(db.get_meta_json(BELOW_REFUSED_CONFLICTS_META) or {})
    done: list[str] = []
    with db.transaction(immediate=True):
        # A folder put back first: what was queued below it is below the
        # refused copy again (_refused_folder_held_above), so until none is left.
        while True:
            more = [
                row["object_id"] for row in db.fetchall(
                    "SELECT o.object_id FROM outbox o JOIN (SELECT id, base_version FROM nodes UNION ALL "
                    "SELECT id, base_version FROM entries) t ON t.id = o.object_id "
                    "WHERE o.kind = 'write' AND t.base_version IS NOT NULL ORDER BY o.seq")
                if (row["object_id"] in refused | noted
                    or _refused_folder_held_above(db, row["object_id"], local=True) is not None)
                and queued_base.copy_of(db, row["object_id"]) is not None
            ]
            if not more:
                break
            for object_id in more:
                queued_base.put_back(db, object_id, queued_base.copy_of(db, object_id))
                client._push_cache.pop(object_id, None)
                done.append(object_id)
        db.set_meta_json(BELOW_REFUSED_CONFLICTS_META, {})
    return done

