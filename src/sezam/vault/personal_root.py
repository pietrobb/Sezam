"""Personal roots (TL7, docs/DESIGN_TEAM_LOG.md §10).

A member's personal folder is a top-level folder whose meta is sealed with a
key of the member's own and says ``personal: true``. It is never the account's
or the organisation's root; the label comes from the signed, sealed meta, so
the server cannot make the org root personal or a personal root the org root.
"""

from __future__ import annotations

from typing import Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import BlobKind, decrypt, encrypt, parse_envelope
from ..models import NodeMeta, bytes_to_ulid, ulid_to_bytes
from . import key_store, outbox, sync_core
from .dek import KeyDoesNotOpen
from .sync_common import REFUSED_DEKS_META


# Review 4acfdde R11 (low): a server older than TL7 refuses every top-level
# node of a member with this error, the member's personal root too. Those
# roots wait on the device (meta below) until the server is updated.
TOP_LEVEL_REFUSED = "write_acl denied (top-level)"
PERSONAL_ROOTS_WAITING_META = "personal_roots_waiting_for_server"


def personal_roots_refused(db, dek_mgr, conflicts: list[dict], accepted: list[str]) -> list[str]:
    """Record which personal roots a pre-TL7 server refused; returns them."""
    before = db.get_meta_json(PERSONAL_ROOTS_WAITING_META) or []
    waiting = set(before) - set(accepted)
    waiting |= {
        c["id"] for c in conflicts
        if c.get("error") == TOP_LEVEL_REFUSED and is_personal_root(db, dek_mgr, c.get("id") or "")
    }
    waiting = {i for i in waiting if db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (i,))}
    if sorted(waiting) != before:
        db.set_meta_json(PERSONAL_ROOTS_WAITING_META, sorted(waiting))
    return sorted(waiting)


def is_personal_root(db, dek_mgr, node_id: str) -> bool:
    """Is ``node_id`` a top-level folder whose own sealed meta marks it
    personal, sealed with a key of this account's own?

    Review 18c300f R16-H2: the mark is what the sealed meta says, so a member
    who holds a team key (a team folder's, or an admin's shared root key)
    could push a top-level node sealed with it that says ``personal``; this
    account's device took it for its personal folder, and what it saved there
    was sealed with a key the member holds. A personal root's key is this
    account's alone: its KEK opens it, no envelope gives it to anyone and the
    team log names no folder with it.
    """
    from .team_log_state import team_key_ids

    row = db.fetchone(
        "SELECT parent_id, encrypted_meta, version FROM nodes WHERE id = ? AND is_deleted = 0",
        (node_id,),
    )
    if row is None or row["parent_id"] is not None or dek_mgr is None:
        return False
    try:
        blob = bytes(row["encrypted_meta"])
        dek_id = bytes_to_ulid(parse_envelope(blob).dek_id)
        dek = dek_mgr.unlock_dek(dek_id)
        plain = decrypt(blob, dek, ulid_to_bytes(node_id), row["version"],
                        expected_blob_kind=BlobKind.NODE_META)
        personal = NodeMeta.from_json(plain).personal
    except KeyDoesNotOpen:  # SPEC G4: what this device called it while it opened
        personal = db.fetchone("SELECT 1 FROM deks WHERE id = ? AND scope = 'personal'", (dek_id,)) is not None
    except (CryptoError, KeyError, ValueError, TypeError):
        return False
    team_keys = team_key_ids(db) | ({dek_id} if dek_mgr.opened_by_envelope(dek_id) else set())
    root = {"id": node_id, "object_type": "node", "dek_id": dek_id, "personal": bool(personal)}
    # The core's personal trees of folders this device applied: signers are not checked again.
    return node_id in sync_core.call("authority_personal_tree", objects=[root], team_keys=sorted(team_keys))["roots"]


def personal_root_ids(db, dek_mgr) -> list[str]:
    """This device's openable personal roots."""
    rows = db.fetchall("SELECT id FROM nodes WHERE parent_id IS NULL AND is_deleted = 0 ORDER BY id")
    return [row["id"] for row in rows if is_personal_root(db, dek_mgr, row["id"])]


def in_personal_tree(db, node_id, roots) -> bool:
    """Is ``node_id`` one of ``roots`` (personal_root_ids) or below one?"""
    objects, current, seen = [], node_id, set()
    while current is not None and current not in seen and len(seen) <= 64:
        row = db.fetchone("SELECT parent_id, dek_id FROM nodes WHERE id = ?", (current,))
        if row is None:
            break
        seen.add(current)
        objects.append({"id": current, "object_type": "node", "parent_ref": row["parent_id"],
                        "dek_id": row["dek_id"], "personal": current in roots})
        current = row["parent_id"]
    return node_id in sync_core.call("authority_personal_tree", objects=objects, team_keys=[])["tree"]


def dek_parent_ref(db, row, detached: dict, roots) -> str | None:
    """The parent a DEK row is sent (and signed) with: none for a key in a
    personal root's tree (TL7), else its folder, or the folder it was
    detached from because this device does not have it (SM64). ``roots``: personal_root_ids."""
    if row["scope"] in ("personal", "tier2") and row["node_id"] and in_personal_tree(db, row["node_id"], roots):
        return None
    return row["node_id"] or detached.get(row["id"])


def fold_personal_tree_keys(db, dek_mgr, team=None) -> int:
    """Move folders below a personal root off keys the server never took.

    The desktop gave such a folder a key of its own. The server takes no key
    of a member's that names a folder, so the folder's name went up (sealed
    under its parent's key) and its items under a key no other device ever
    got. A personal tree has one key, as on the web and the phone: the
    folder's items, subfolders' names and history are resealed under its
    parent's key, and the stray key is dropped. Keys the server holds stay.
    ``team`` (its rejoin of a server that lost them, R13 i9): also a key the
    member made for a folder while it was the admin. The server refused it,
    and the folder was lost.
    Returns how many keys were folded.
    """
    landed = db.get_meta_json("pushed_dek_versions") or {}
    named = {*team.dek_index, *(db.get_meta_json("foreign_dek_ids") or [])} if team is not None else None
    rows = [
        row for row in db.fetchall(
            "SELECT d.id, d.node_id FROM deks d JOIN nodes n ON n.id = d.node_id AND n.dek_id = d.id "
            "WHERE d.scope = 'folder' AND n.parent_id IS NOT NULL AND n.is_deleted = 0"
        )
        if (row["id"] not in landed or named is not None and row["id"] not in named) and not db.fetchone(
            "SELECT 1 FROM access_envelopes WHERE dek_id = ? UNION ALL "
            "SELECT 1 FROM dek_archive WHERE replaced_by = ?", (row["id"], row["id"])
        )
    ]
    if not rows:
        return 0
    roots = set(personal_root_ids(db, dek_mgr))
    if team is not None:
        from .team_log_state import team_folder_at_or_above

        # Never under a key others hold: that would show them the folder.
        roots |= {row["id"] for row in db.fetchall("SELECT id, dek_id FROM nodes WHERE parent_id IS NULL")
                  if row["dek_id"] not in named}
        rows = [row for row in rows if team_folder_at_or_above(db, team, row["node_id"]) is None]
    rows = [row for row in rows if in_personal_tree(db, row["node_id"], roots)]

    def depth(node_id):
        n = 0
        while node_id is not None and n < 64:
            row = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (node_id,))
            node_id, n = (row["parent_id"] if row else None), n + 1
        return n

    for row in sorted(rows, key=lambda r: depth(r["node_id"])):  # parents first
        try:
            _fold_key(db, dek_mgr, row["id"], row["node_id"])
        except (CryptoError, KeyError):
            continue  # the folder waits for a key that opens; the others go on
    return len(rows)


PREJOIN_ROOT_NAME = "Personal"


def make_prejoin_root_personal(db, dek_mgr, root_id: str) -> bool:
    """Turn the root a vault filled before joining someone's organisation into
    the member's personal root (review f474fc4 R18-H2).

    The server takes no member's top-level folder that is not personal, nor a
    member's key that names a folder: the root, its folders and their items
    were refused on every push and stayed on one device. As a personal root
    it is the member's alone, sealed with the root's own key; a folder below
    it with a key of its own takes the root's (a personal tree has one key).
    Inside the caller's transaction. Returns whether the root was turned.
    """
    row = db.fetchone(
        "SELECT n.encrypted_meta, n.dek_id, n.version, d.scope, d.node_id FROM nodes n "
        "JOIN deks d ON d.id = n.dek_id WHERE n.id = ? AND n.parent_id IS NULL AND n.is_deleted = 0",
        (root_id,),
    )
    landed = db.get_meta_json("pushed_dek_versions") or {}
    if (row is None or row["scope"] != "root" or row["node_id"] not in (None, root_id) or row["dek_id"] in landed
            or dek_mgr.opened_by_envelope(row["dek_id"])):
        return False
    key_id = row["dek_id"]
    key_store.keep_all_openable(db, dek_mgr)  # R1: a folded key's row goes, the key stays
    key = dek_mgr.unlock_dek(key_id)
    meta = NodeMeta.from_json(decrypt(bytes(row["encrypted_meta"]), key, ulid_to_bytes(root_id), row["version"],
                                      expected_blob_kind=BlobKind.NODE_META))
    meta.name, meta.personal = PREJOIN_ROOT_NAME, True
    changes = moved_subtree_keys(db, root_id, key_id, into_personal=True)
    reseal_moved_subtree(db, dek_mgr, root_id, changes, typed_too=True)
    outbox.queue_write(db, root_id)
    db.execute(
        "UPDATE nodes SET encrypted_meta = ?, version = ? WHERE id = ?",
        (encrypt(meta.to_json(), key, ulid_to_bytes(key_id), ulid_to_bytes(root_id),
                 version=row["version"] + 1, blob_kind=BlobKind.NODE_META), row["version"] + 1, root_id),
    )
    db.execute("UPDATE deks SET scope = 'personal' WHERE id = ?", (key_id,))
    for old_id in {old for old, _ in changes.values()} - {key_id}:
        if old_id in landed or db.fetchone(
            "SELECT 1 FROM nodes WHERE dek_id = ? UNION ALL SELECT 1 FROM entries WHERE dek_id = ? "
            "UNION ALL SELECT 1 FROM entry_history WHERE dek_id = ?", (old_id, old_id, old_id)
        ):
            continue
        db.execute("DELETE FROM deks WHERE id = ?", (old_id,))
        stale = dek_mgr._dek_cache.pop(old_id, None)
        if stale is not None:
            stale[:] = b"\x00" * len(stale)
    return True


def served_root_to_adopt(db, dek_mgr, rows):
    """The top-level node a device takes as its root among those the server
    serves: one its keys open (else the account's own), never a personal root (TL7).

    With several admins the server holds several roots, and an admin envelope
    opens the others' too. The account's own root is the one under its KEK; a
    root reachable only by envelope (a member's adopted org root) is the
    fallback; the lower id wins among equals. A member's own top-level folder
    is served too and opens for nobody else: it is never a candidate.

    ``rows`` are local rows (``id``, ``dek_id``) of served top-level nodes.
    Returns the row, or None when none of them is it. One rule for a
    pull's adoption and for a full resync (INV-2).
    """
    from .. import teamlog
    from .reseal_plan import confirmed_team

    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    closed = None
    for row in sorted(rows, key=lambda row: (row["dek_id"] in foreign, row["id"])):
        if is_personal_root(db, dek_mgr, row["id"]):
            continue  # TL7: the account's personal root is never its root.
        try:
            dek_mgr.unlock_dek(row["dek_id"])
        except KeyDoesNotOpen:
            closed = closed or row
            continue
        except (CryptoError, KeyError, ValueError):
            continue  # Not our tree (e.g. a member without an envelope yet).
        return row
    # SPEC G4: this account's own root, though its key does not open here yet.
    # The root this device made for itself instead went up beside it, and once
    # the key opened, everything below the account's root stayed out of sight.
    team = confirmed_team(db) if closed else None
    return closed if team is None or teamlog.is_admin(team, db.get_meta("user_id")) else None


def take_root_made_meanwhile(client) -> None:
    """R13 phone-check: before a push that sends this vault's root. Another
    device of the account (a member's phone too, now) may have made its root
    since this one joined; a second one sent beside it stays for good, and
    neither device shows the other's folders. Pulled only when the server
    lists a top-level folder of this account's that is not here: the pull
    takes it instead of this root (``_adopt_server_root``). An account
    outside a team log always has the root its first device made.
    """
    db = client._db
    if client.team_state() is not None and outbox.has_write(db, db.get_meta("root_node_id") or "") and any(
        obj.get("object_type") == "node" and not obj.get("parent_ref") and client._signer_id(obj) == client._user_id
        and not db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (obj["id"],))
        for obj in client._fetch_pull_pages(0)["objects"]
    ):
        client.pull()


def drop_unsent_root(db, dek_mgr, root_id: str, key_id: str, served_keys=()) -> None:
    """Remove the root this vault made for itself once a served root this
    device opens took its place (a pull's adoption, a full resync): the server
    never held it and nothing is below it. Kept as a second top-level folder
    it went up with the next push, and every device of the account got a
    folder 'Root' nobody made.

    Its key goes with it, unless the server holds it (``served_keys``, or it
    was pushed) or something here is still sealed with it. Inside the caller's
    transaction.
    """
    db.execute("UPDATE deks SET node_id = NULL WHERE node_id = ?", (root_id,))
    db.execute("DELETE FROM nodes WHERE id = ?", (root_id,))
    if key_id in served_keys or key_id in (db.get_meta_json("pushed_dek_versions") or {}) or db.fetchone(
        "SELECT 1 FROM nodes WHERE dek_id = ? UNION ALL SELECT 1 FROM entries WHERE dek_id = ? "
        "UNION ALL SELECT 1 FROM entry_history WHERE dek_id = ? "
        "UNION ALL SELECT 1 FROM access_envelopes WHERE dek_id = ? "
        "UNION ALL SELECT 1 FROM dek_archive WHERE replaced_by = ?", (key_id,) * 5
    ):
        return
    db.execute("DELETE FROM deks WHERE id = ?", (key_id,))
    dek_mgr._forget_cached(key_id)  # as the key's row: not kept until the vault locks


def new_pristine_root(db, dek_mgr) -> str:
    """A new, empty root, as ``Vault.create`` makes one: a member who joined
    with a vault that held nothing has this; inside the caller's transaction."""
    from ..models import new_ulid

    key_id, key = dek_mgr.create_dek("root")
    root_id = new_ulid()
    outbox.queue_write(db, root_id)
    db.execute(
        "INSERT INTO nodes (id, parent_id, encrypted_meta, dek_id, version, is_deleted) VALUES (?, NULL, ?, ?, 1, 0)",
        (root_id, encrypt(NodeMeta(name="Root").to_json(), key, ulid_to_bytes(key_id), ulid_to_bytes(root_id),
                          version=1, blob_kind=BlobKind.NODE_META), key_id),
    )
    db.set_meta("root_node_id", root_id)
    return root_id


def _resealer(old_key, new_key, new_id: str):
    def reseal(blob, object_id, version, deleted, kind, padded=True):
        from .sealed import open_sealed

        plain, _ = open_sealed(blob, old_key, object_id, version, kind, deleted=deleted)
        # A tombstone's blobs stay one version below the row (sealed.py).
        return encrypt(
            plain, new_key, ulid_to_bytes(new_id), ulid_to_bytes(object_id),
            version=version if deleted else version + 1, blob_kind=kind, enable_padding=padded,
        )
    return reseal


def moved_subtree_keys(
    db, node_id: str, new_parent_key: str, into_personal: bool, logged=None,
) -> dict[str, tuple]:
    """The key each folder of a moved subtree takes: {node_id: (old_key, new_key)}.

    Review 1141a20 (R9-E): a folder without a key of its own uses its
    parent's, so after a move it takes the new parent's; one with its own key
    keeps it. A personal tree has one key, the owner's: there every folder
    takes it. Only the folders whose key changes are named.

    ``logged``: the team log's key ids when the target is in a team folder.
    There a folder keeps its own key only if the log names it (review e443cbc
    R15: every client refuses what a key the log does not know seals).
    """
    changes: dict[str, tuple] = {}
    todo = [(node_id, new_parent_key)]
    seen: set[str] = set()  # R16-Z SM22: a parent cycle ends the walk
    while todo:
        current, parent_key = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        row = db.fetchone(
            "SELECT n.dek_id, d.node_id AS key_owner FROM nodes n "
            "LEFT JOIN deks d ON d.id = n.dek_id WHERE n.id = ?", (current,)
        )
        keeps = row["key_owner"] == current and (logged is None or row["dek_id"] in logged)
        key = parent_key if into_personal or not keeps else row["dek_id"]
        if key != row["dek_id"]:
            changes[current] = (row["dek_id"], key)
        todo.extend((r["id"], key) for r in db.fetchall("SELECT id FROM nodes WHERE parent_id = ?", (current,)))
    return changes


def without_what_waits(db, dek_mgr, changes: dict, left) -> dict:
    """``changes`` without a folder of ``left`` that was put here or made here and waits, for it is sealed
    for other readers than those here (sync_send.SendKeys), and what is below it: what it holds stays with it.
    Only a move the user makes to other readers takes it along (crud.move_node). Nor one in the trash that the
    server has in the trash of another folder: it waited here when it was deleted (carried_by_delete)."""
    from .reseal_plan import confirmed_team
    from .sync_send import SendKeys, unsent_rows

    keys, waits = SendKeys(db, dek_mgr, confirmed_team(db)), {row["id"] for row in db.fetchall(
        "SELECT id FROM nodes WHERE is_deleted = 1 AND base_version = version AND NULLIF(base_parent, '') <> parent_id")}
    waits |= {folder for folder, row in unsent_rows(db).items() if folder in changes and folder in left
              and (row["base_parent"] or None) != (row["parent"] or None) and keys.now(row) is None}
    return {f: keys_of for f, keys_of in changes.items() if not waits & set(_folders_above(db, f))} if waits else changes


def _folders_above(db, folder: str) -> list[str]:
    """``folder`` and those above it."""
    seen: list[str] = []
    while folder and folder not in seen:
        seen.append(folder)
        row = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))
        folder = row["parent_id"] if row else None
    return seen


def reseal_moved_subtree(
    db, dek_mgr, node_id: str, changes: dict[str, tuple], trash: bool = True, typed_too: bool = False,
) -> None:
    """Reseal what a moved subtree's folders hold under their new keys.

    Inside the caller's transaction. For each folder in ``changes``: its items
    sealed with the folder's key and their history, and the names of its
    subfolders; the moved folder's own name the caller has resealed.

    ``trash`` False: a delete this device has not to send stays on its key.
    So does what was typed and is unsent, for the sender alone gives that
    another key (sync_send.py). ``typed_too``: the user moves the folder
    himself, or all of it stays his alone.
    """
    from .own_text import for_the_sender

    left = () if typed_too else for_the_sender(db, dek_mgr)
    if not typed_too:
        changes = without_what_waits(db, dek_mgr, changes, left)
    live = "" if trash else " AND (is_deleted = 0 OR id IN (SELECT object_id FROM outbox WHERE kind = 'write'))"
    keys: dict[str, bytearray] = {}

    def key(dek_id):
        if dek_id not in keys:
            keys[dek_id] = dek_mgr.unlock_dek(dek_id)
        return keys[dek_id]

    for folder, (old_id, new_id) in changes.items():
        reseal = _resealer(key(old_id), key(new_id), new_id)
        # Only what the old key seals, as for the subfolders' names below.
        # R16-N21 (TeamLogMachine@37): a full resync gave a folder back the
        # key of its own this device had folded away; an item kept there,
        # sealed with the team folder's retired key, does not open with it
        # (_reseal_under_successors moves a live one onto the current key).
        for entry in db.fetchall(
            "SELECT id, encrypted_meta, encrypted_data, version, is_deleted FROM entries "
            "WHERE node_id = ? AND dek_id IS NULL AND substr(encrypted_meta, 4, 26) = ?" + live,
            (folder, ulid_to_bytes(old_id)),
        ):
            if entry["id"] in left:
                db.execute("UPDATE entries SET dek_id = ? WHERE id = ?", (old_id, entry["id"]))
                continue
            deleted = bool(entry["is_deleted"])
            outbox.queue_write(db, entry["id"])
            db.execute(
                "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, version = ? "
                "WHERE id = ?",
                (reseal(entry["encrypted_meta"], entry["id"], entry["version"], deleted, BlobKind.ENTRY_META),
                 reseal(entry["encrypted_data"], entry["id"], entry["version"], deleted, BlobKind.ENTRY_DATA),
                 entry["version"] + 1, entry["id"]),
            )
            for snap in db.fetchall(
                "SELECT id, encrypted_snapshot FROM entry_history WHERE entry_id = ? AND dek_id = ?",
                (entry["id"], old_id),
            ):
                plain = decrypt(bytes(snap["encrypted_snapshot"]), key(old_id), ulid_to_bytes(snap["id"]), 1,
                                expected_blob_kind=BlobKind.HISTORY_SNAPSHOT)
                db.execute(
                    "UPDATE entry_history SET encrypted_snapshot = ?, dek_id = ? WHERE id = ?",
                    (encrypt(plain, key(new_id), ulid_to_bytes(new_id), ulid_to_bytes(snap["id"]),
                             version=1, blob_kind=BlobKind.HISTORY_SNAPSHOT), new_id, snap["id"]),
                )
        for child in db.fetchall(
            "SELECT id, encrypted_meta, version, is_deleted FROM nodes "
            "WHERE parent_id = ? AND substr(encrypted_meta, 4, 26) = ?" + live,
            (folder, ulid_to_bytes(old_id))
        ):
            if child["id"] in left:
                continue
            outbox.queue_write(db, child["id"])
            db.execute(
                "UPDATE nodes SET encrypted_meta = ?, version = ? WHERE id = ?",
                (reseal(child["encrypted_meta"], child["id"], child["version"],
                        bool(child["is_deleted"]), BlobKind.NODE_META),
                 child["version"] + 1, child["id"]),
            )
    for folder, (_, new_id) in changes.items():
        outbox.queue_write(db, folder)
        db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (new_id, folder))


# This device's own write: not sent yet, or the copy the server holds.
_OWN_WRITE = (
    "(EXISTS (SELECT 1 FROM outbox o WHERE o.kind = 'write' AND o.object_id = {t}.id) "
    "OR EXISTS (SELECT 1 FROM object_sent_version s WHERE s.object_id = {t}.id AND s.version = {t}.version))"
)


def follow_pulled_move(
    db, dek_mgr, node_id: str, team, held_in: Optional[str] = None, signer: Optional[str] = None,
) -> list[str]:
    """Another device moved folder ``node_id``: here too its subtree takes the
    target's keys. Inside the caller's transaction; returns what was resealed.

    Deep run 48956113530 (sa0): A moved a folder below a team folder with a
    key of its own and resealed what it held there (move_node). B, which
    pulled the move, kept the folder on its former key (_apply_node keeps a
    known folder's key), so every item B then wrote there was sealed with
    another folder's team key and no other device applied it; the item B had
    written there before it pulled the move stayed under the former key too
    and A never showed it. The folders take the keys the mover gave them
    (moved_subtree_keys, the same rule), and this device's own live writes
    the mover could not reseal (unsent, or sent while the move was on its way)
    are sealed again one version up, as the mover seals what it holds. Another
    writer's item stays as it is: its writer's device seals it again.

    A device that does not hold a key of the two (a member the folder moved
    away from) only takes the key's id, as its new device would, and so does
    an account the team log gives no write access in the target: the server
    would refuse what it sealed again, on every push.

    R13 r2-launder: a new device of the account can have signed a move a
    member forged with the server (vault/misplaced.py). So an own item whose
    new key a member may hold who may not hold its own does not follow: it
    goes back into the folder of its key (put_home).
    By the team folder each folder is in, not the one the moved folder went
    to: Ops itself moved on, with Sub forged into it in the same pull, is
    above no team folder, and Sub's items went out under Ops's key (review 3).
    What a key of this account alone seals goes all, not only this device's
    own writes; such a folder moved by another account (``signer``) goes back
    into ``held_in`` itself (undo_foreign_move).
    What was typed and is unsent stays as it is, where it is: the sender alone
    says where it may go (package 3.2, sync_send.py).
    """
    from .. import teamlog
    from .own_text import for_the_sender
    from .misplaced import put_home, undo_foreign_move, widens
    from .team_log_state import team_folder_at_or_above

    row = db.fetchone("SELECT parent_id, is_deleted FROM nodes WHERE id = ?", (node_id,))
    if row is None or row["parent_id"] is None or row["is_deleted"]:
        return []
    parent = db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (row["parent_id"],))
    if parent is None:
        return []
    into_personal = in_personal_tree(db, row["parent_id"], set(personal_root_ids(db, dek_mgr)))
    target = team_folder_at_or_above(db, team, row["parent_id"])
    if target is not None and undo_foreign_move(db, dek_mgr, team, node_id, target, held_in, signer):
        return [node_id]
    changes = moved_subtree_keys(
        db, node_id, parent["dek_id"], into_personal, team.dek_index if target else None)
    resealed: list[str] = []
    me = db.get_meta("user_id")
    own_root = db.get_meta("root_node_id") if team is None or teamlog.is_admin(team, me) else next(
        iter(personal_root_ids(db, dek_mgr)), None)
    gone_home: set[str] = set()
    the_senders = for_the_sender(db, dek_mgr)
    changes = without_what_waits(db, dek_mgr, changes, the_senders)

    for folder, (old_id, new_id) in changes.items():
        above = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))["parent_id"]
        if folder in gone_home or above in gone_home:
            gone_home.add(folder)  # it went home with the folder above it
            continue
        within = team_folder_at_or_above(db, team, folder)
        seals = within is None or teamlog.may_write(team, within, me)
        apart = widens(team, old_id, within)
        alone = apart and old_id not in team.dek_index
        if alone and own_root is None:
            continue  # nowhere to put what it holds: it keeps its key
        db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (new_id, folder))
        if not seals:
            continue
        own = "" if alone else "AND " + _OWN_WRITE
        try:
            old_key, new_key = dek_mgr.unlock_dek(old_id), dek_mgr.unlock_dek(new_id)
        except (CryptoError, KeyError):
            continue
        reseal = _resealer(old_key, new_key, new_id)
        for entry in db.fetchall(
            "SELECT id, encrypted_meta, encrypted_data, version FROM entries "
            "WHERE node_id = ? AND dek_id IS NULL AND is_deleted = 0 AND substr(encrypted_meta, 4, 26) = ? "
            + own.format(t="entries"), (folder, ulid_to_bytes(old_id)),
        ):
            if entry["id"] in the_senders:
                continue
            if apart:
                if put_home(db, dek_mgr, team, "entry", entry, own_root):
                    resealed.append(entry["id"])
                continue
            outbox.queue_write(db, entry["id"])
            db.execute(
                "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, version = ? WHERE id = ?",
                (reseal(entry["encrypted_meta"], entry["id"], entry["version"], False, BlobKind.ENTRY_META),
                 reseal(entry["encrypted_data"], entry["id"], entry["version"], False, BlobKind.ENTRY_DATA),
                 entry["version"] + 1, entry["id"]),
            )
            for snap in db.fetchall(
                "SELECT id, encrypted_snapshot FROM entry_history WHERE entry_id = ? AND dek_id = ?",
                (entry["id"], old_id),
            ):
                plain = decrypt(bytes(snap["encrypted_snapshot"]), old_key, ulid_to_bytes(snap["id"]), 1,
                                expected_blob_kind=BlobKind.HISTORY_SNAPSHOT)
                db.execute(
                    "UPDATE entry_history SET encrypted_snapshot = ?, dek_id = ? WHERE id = ?",
                    (encrypt(plain, new_key, ulid_to_bytes(new_id), ulid_to_bytes(snap["id"]),
                             version=1, blob_kind=BlobKind.HISTORY_SNAPSHOT), new_id, snap["id"]),
                )
            resealed.append(entry["id"])
        # What stays on its key is noted with it (as _resolve_entry_deks does
        # with the next pull): until then this device could not read it.
        named = "CAST(substr(encrypted_meta, 4, 26) AS TEXT)"
        db.execute(
            f"UPDATE entries SET dek_id = {named} WHERE node_id = ? AND dek_id IS NULL AND is_deleted = 0 "
            f"AND {named} != ? AND {named} IN (SELECT id FROM deks)", (folder, new_id))
        for child in db.fetchall(
            "SELECT id, encrypted_meta, version FROM nodes "
            "WHERE parent_id = ? AND is_deleted = 0 AND substr(encrypted_meta, 4, 26) = ? "
            + own.format(t="nodes"), (folder, ulid_to_bytes(old_id)),
        ):
            if child["id"] in the_senders:
                continue
            if apart:
                if put_home(db, dek_mgr, team, "node", child, own_root):
                    resealed.append(child["id"])
                gone_home.add(child["id"])
                continue
            outbox.queue_write(db, child["id"])
            db.execute(
                "UPDATE nodes SET encrypted_meta = ?, version = ? WHERE id = ?",
                (reseal(child["encrypted_meta"], child["id"], child["version"], False, BlobKind.NODE_META),
                 child["version"] + 1, child["id"]),
            )
            resealed.append(child["id"])
    return resealed


def _fold_key(db, dek_mgr, old_id: str, node_id: str) -> None:
    parent = db.fetchone(
        "SELECT p.dek_id FROM nodes n JOIN nodes p ON p.id = n.parent_id WHERE n.id = ?", (node_id,)
    )
    new_id = parent["dek_id"]
    old_key, new_key = dek_mgr.unlock_dek(old_id), dek_mgr.unlock_dek(new_id)
    reseal = _resealer(old_key, new_key, new_id)

    with db.transaction():
        key_store.keep_all_openable(db, dek_mgr)  # R1: the folded key's row goes, the key stays
        folders = [r["id"] for r in db.fetchall("SELECT id FROM nodes WHERE dek_id = ?", (old_id,))]
        header = ulid_to_bytes(old_id)
        for folder in folders:
            for entry in db.fetchall(
                "SELECT id, encrypted_meta, encrypted_data, version, is_deleted FROM entries "
                "WHERE node_id = ? AND dek_id IS NULL", (folder,)
            ):
                deleted = bool(entry["is_deleted"])
                outbox.queue_write(db, entry["id"])
                db.execute(
                    "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, version = ? "
                    "WHERE id = ?",
                    (reseal(entry["encrypted_meta"], entry["id"], entry["version"], deleted,
                            BlobKind.ENTRY_META),
                     reseal(entry["encrypted_data"], entry["id"], entry["version"], deleted,
                            BlobKind.ENTRY_DATA),
                     entry["version"] + 1, entry["id"]),
                )
            for child in db.fetchall(
                "SELECT id, encrypted_meta, version, is_deleted FROM nodes "
                "WHERE parent_id = ? AND substr(encrypted_meta, 4, 26) = ?", (folder, header)
            ):
                outbox.queue_write(db, child["id"])
                db.execute(
                    "UPDATE nodes SET encrypted_meta = ?, version = ? WHERE id = ?",
                    (reseal(child["encrypted_meta"], child["id"], child["version"],
                            bool(child["is_deleted"]), BlobKind.NODE_META),
                     child["version"] + 1, child["id"]),
                )
        for snap in db.fetchall(
            "SELECT id, encrypted_snapshot FROM entry_history WHERE dek_id = ?", (old_id,)
        ):
            plain = decrypt(bytes(snap["encrypted_snapshot"]), old_key, ulid_to_bytes(snap["id"]), 1,
                            expected_blob_kind=BlobKind.HISTORY_SNAPSHOT)
            db.execute(
                "UPDATE entry_history SET encrypted_snapshot = ?, dek_id = ? WHERE id = ?",
                (encrypt(plain, new_key, ulid_to_bytes(new_id), ulid_to_bytes(snap["id"]), version=1,
                         blob_kind=BlobKind.HISTORY_SNAPSHOT), new_id, snap["id"]),
            )
        db.execute("UPDATE nodes SET dek_id = ? WHERE dek_id = ?", (new_id, old_id))
        db.execute("DELETE FROM deks WHERE id = ?", (old_id,))
        old_key[:] = b"\x00" * len(old_key)
        dek_mgr._dek_cache.pop(old_id, None)
        refused = db.get_meta_json(REFUSED_DEKS_META) or []
        if old_id in refused:
            db.set_meta_json(REFUSED_DEKS_META, [k for k in refused if k != old_id])
