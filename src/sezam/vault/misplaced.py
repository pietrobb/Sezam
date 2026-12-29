"""Copies sealed with a team folder's key that sit in another folder's tree.

R13 r2-launder. Carol writes in Ops and works with the server: it serves the
folder Sub of Fin one version up with parent Ops, signed by Carol. A device
that holds no earlier copy of Sub takes it (nothing there says otherwise) and
signs it with its next re-key of Ops or edit of Sub. That signature makes the
move valid on every device: the admin's laptop, which wrote item x in Sub,
followed the move and sealed x (still under Fin's key) again under Ops's key,
so Ops's readers read a secret nobody had shared with them, Carol included,
who need not be in Fin at all.

So the key decides who a copy is for, never the tree above it. Nothing a
device does on its own seals a copy again under a key that a member may hold
who may not hold the copy's own:

- a pulled folder move (follow_pulled_move): this device's own item goes back
  into the folder of its key (``home``) when the new place would widen who
  reads it; otherwise it follows the folder, as before;
- a pulled copy that takes an item to another folder leaves the fields held
  here in the item's history (leaves_its_folder): the forged copy the other
  device signed can carry any fields, and this was the last honest copy;
- a copy left on the key a re-key replaced, in another team folder's tree,
  comes back into the folder of that key after the re-key landed, one by one
  (bring_home.py); the re-key itself holds only what is in the folder.

A move the user makes is the user's choice, and it takes everything in the
folder to its new readers (take_strays_along). A change in place never gives
an item new readers (sealed_for_readers_here): an edit, a new name, a lower
tier, a restore from the trash (crud._key_in_place).
"""

from __future__ import annotations

import base64
from typing import Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import BlobKind, encrypt, parse_envelope
from ..models import EntryData, EntryMeta, NodeMeta, bytes_to_ulid, ulid_to_bytes
from . import outbox, queued_base
from .rekey_net import stays_because
from .sealed import MAX_OBJECT_VERSION, open_sealed
from .sync_common import logger
from .team_log_state import team_folder_at_or_above

# id -> pulled folder or item the log refused as sealed with another folder's
# team key: judged again once the folder above it is in that key's folder;
# brought home once that folder is re-keyed (bring_home.py). Also a refused
# copy of what is held here by who may write it (take_newer_contents).
OTHER_KEY_WRITES_META = "writes_under_another_folders_key"
# Folder a pull moved -> [the folder it was in, who signed the move]; until
# follow_pulled_move has seen it.
PULLED_MOVES_META = "folders_moved_by_a_pull"
OTHER_FOLDERS_KEY = "sealed with another folder's team key"


def header_key(blob) -> Optional[str]:
    try:
        return bytes_to_ulid(parse_envelope(bytes(blob)).dek_id)
    except ValueError:
        return None


def one_key_payload(object_type: str, payload: bytes) -> bool:
    """False for an item whose name and fields are sealed with different keys.

    Every client seals both with one key, and the item is judged by the key
    its name is sealed with (core sealing_dek_id). A member who writes in Ops,
    with the server, put the fields of an item of a folder they never were in
    behind a name sealed with Ops's key; the page opened both and sealed them
    under Ops's key with its next edit or re-key. No client writes such an
    item, so its key is none the team log knows."""
    if object_type != "entry" or len(payload) < 4:
        return True
    cut = 4 + int.from_bytes(payload[:4], "big")
    name, fields = header_key(payload[4:cut]), header_key(payload[cut:])
    return name is None or fields is None or name == fields


def belongs_to_its_key(team, obj: dict, signer: str) -> bool:
    """Whether pulled folder or item ``obj`` would be valid in the folder its
    key belongs to: sealed with that folder's current key by an account that
    may write there. What Carol alone vouches for never goes in."""
    from .sync_writers import _sealing_dek_id

    key = _sealing_dek_id(obj)
    found = team.dek_index.get(key) if team is not None else None
    return found is not None and teamlog.item_refusal(
        team, signer, obj["id"], found[0], key, False, sealing=False) is None


def edits_what_is_held(db, team, obj: dict, signer: str) -> bool:
    """Whether refused ``obj`` is a copy of a live folder or item held here by
    who may write in the folder of its key now, whatever became of that key:
    a newer one is that member's edit (take_newer_contents)."""
    from .sync_writers import _sealing_dek_id

    found = team.dek_index.get(_sealing_dek_id(obj)) if team is not None else None
    return found is not None and teamlog.may_write(team, found[0], signer) and db.fetchone(
        "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0 UNION ALL "
        "SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (obj["id"], obj["id"])) is not None


def folder_served_in(db, team, objects: list[dict], obj: dict) -> Optional[str]:
    """The team folder pulled ``obj`` is in on the server, as far as the pulled
    ``objects`` and the folders held here say."""
    above = {o["id"]: o.get("parent_ref") for o in objects if o.get("object_type") == "node"}
    place, walked = obj.get("parent_ref"), set()
    while place in above and place not in team.folders and place not in walked:
        walked.add(place)
        place = above[place]
    return team_folder_at_or_above(db, team, place)


def widens(team, old_key: str, target: Optional[str]) -> bool:
    """Whether sealing what ``old_key`` seals for team folder ``target``
    (None: a folder outside the log, this account's alone) lets a member read
    it who may not hold ``old_key``."""
    if team is None or target is None:
        return False
    readers = teamlog.readers(team, target)
    found = team.dek_index.get(old_key)
    if found is None:
        return True  # a key of this account alone
    return not readers <= teamlog.readers(team, found[0])


def leaves_its_folder(team, held_name: bytes, pulled_name: bytes) -> bool:
    """Whether a pulled copy of an item is sealed for another folder than the
    copy held: another team folder's key, or a team key for this account's."""
    if team is None:
        return False
    held, pulled = ((team.dek_index.get(header_key(blob) or "") or [None])[0] for blob in (held_name, pulled_name))
    return held != pulled


def note_pulled_move(db, node_id: str, held_in: Optional[str], signer: str) -> None:
    """A pull moved folder ``node_id`` out of ``held_in``; follow_pulled_move
    is due. Of several moves the first folder it was in, the last signer."""
    noted = db.get_meta_json(PULLED_MOVES_META) or {}
    noted[node_id] = [noted[node_id][0] if node_id in noted else held_in, signer]
    db.set_meta_json(PULLED_MOVES_META, noted)


def undo_foreign_move(db, dek_mgr, team, node_id: str, target: str, held_in: Optional[str],
                      signer: Optional[str]) -> bool:
    """A folder with a key of this account alone that another account's copy
    moved below team folder ``target``: no client moves one so (the server
    takes no write of a member's outside the team folders), so it goes back
    where it was, its name sealed again one version up; what it holds never
    left its key. Inside the caller's transaction."""
    row = db.fetchone("SELECT dek_id, encrypted_meta, version FROM nodes WHERE id = ?", (node_id,))
    if (signer is None or signer == db.get_meta("user_id") or teamlog.is_admin(team, signer)
            or not widens(team, row["dek_id"], target)):
        return False
    if held_in is not None and not db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (held_in,)):
        held_in = db.get_meta("root_node_id")
    try:
        key_id, key = dek_mgr.get_dek_for_node(held_in) if held_in else (row["dek_id"], dek_mgr.unlock_dek(row["dek_id"]))
        name = header_key(row["encrypted_meta"])
        plain = open_sealed(row["encrypted_meta"], dek_mgr.unlock_dek(name), node_id, row["version"],
                            BlobKind.NODE_META, deleted=False)[0]
    except (CryptoError, KeyError, ValueError):
        return False
    outbox.queue_write(db, node_id)
    db.execute(
        "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, version = ? WHERE id = ?",
        (held_in, encrypt(plain, key, ulid_to_bytes(key_id), ulid_to_bytes(node_id),
                          version=row["version"] + 1, blob_kind=BlobKind.NODE_META), row["version"] + 1, node_id),
    )
    logger.warning("Folder %s of this account, moved by %s into a team folder, is back where it was", node_id, signer)
    return True


def key_line(team, key: str) -> list[str]:
    """``key`` and the other keys its team folder has had."""
    found = team.dek_index.get(key) if team is not None else None
    return [key] if found is None else [gen[0] for gen in team.folders[found[0]]]


def newest_held(db, dek_mgr, team, key: str, folder: Optional[str]) -> Optional[tuple[str, bytes, bytearray]]:
    """For this device's unsent delete, under the replaced ``key`` of a team
    folder and in ``folder``, which has no key for it: (``key``, id of the
    newest key of that team folder this device opens, that key), or None. Kept
    on ``key``, a member's newer contents (_under_the_queued_change) and the
    user's own went to the trash readable for a member removed since
    (edit-vs-move review 2). In its own folder it stays, as before (R18-H3)."""
    if team_folder_at_or_above(db, team, folder) == team.dek_index[key][0]:
        return None
    line = key_line(team, key)
    for newer in reversed(line[line.index(key) + 1:]):
        try:
            return key, ulid_to_bytes(newer), dek_mgr.unlock_dek(newer)
        except (CryptoError, KeyError, ValueError):
            continue
    return None


def home(db, dek_mgr, team, old_key: str, own_root: Optional[str]) -> Optional[tuple[str, str, bytearray]]:
    """(folder, key id, key) a copy sealed with ``old_key`` belongs to: the
    team folder of the key, or for a key the log does not name this account's
    own root. None: that folder is gone or its key is not held here."""
    found = team.dek_index.get(old_key) if team is not None else None
    folder = found[0] if found else own_root
    if folder is None or not db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (folder,)):
        return None
    try:
        key_id, key = dek_mgr.get_dek_for_node(folder)
    except (CryptoError, KeyError, ValueError):
        return None
    if found and (key_id not in team.dek_index or team.dek_index[key_id][0] != folder):
        return None
    return folder, key_id, key


def put_home(db, dek_mgr, team, kind: str, row, own_root: Optional[str]) -> bool:
    """This device's own folder or item ``row`` (its live table row), left
    behind by a folder another device moved, goes back into the folder its
    key belongs to (home), sealed one version up. Inside the caller's
    transaction; False: that folder is not usable here, it stays as it is."""
    from .personal_root import moved_subtree_keys, reseal_moved_subtree

    old_key = header_key(row["encrypted_meta"])
    place = home(db, dek_mgr, team, old_key, own_root)
    if place is None:
        return False
    folder, key_id, key = place
    old = dek_mgr.unlock_dek(old_key)

    def reseal(blob, blob_kind: BlobKind) -> bytes:
        plain = open_sealed(blob, old, row["id"], row["version"], blob_kind, deleted=False)[0]
        return encrypt(plain, key, ulid_to_bytes(key_id), ulid_to_bytes(row["id"]),
                       version=row["version"] + 1, blob_kind=blob_kind)

    outbox.queue_write(db, row["id"])
    if kind == "entry":
        db.execute(
            "UPDATE entries SET node_id = ?, dek_id = NULL, encrypted_meta = ?, encrypted_data = ?, version = ? "
            "WHERE id = ?",
            (folder, reseal(row["encrypted_meta"], BlobKind.ENTRY_META),
             reseal(row["encrypted_data"], BlobKind.ENTRY_DATA), row["version"] + 1, row["id"]),
        )
        return True
    db.execute(
        "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, version = ? WHERE id = ?",
        (folder, reseal(row["encrypted_meta"], BlobKind.NODE_META), row["version"] + 1, row["id"]),
    )
    logged = team.dek_index if team is not None and team_folder_at_or_above(db, team, folder) else None
    reseal_moved_subtree(db, dek_mgr, row["id"], moved_subtree_keys(db, row["id"], key_id, False, logged))
    return True


SEALED_FOR_OTHERS = (
    "It is sealed for the readers of another folder than the one it is in (a folder above it was moved or shared "
    "by another device). Move it into the folder it belongs to; an item moved into the folder it is in "
    "now is sealed for everyone who reads that one."
)


class OtherReaders(ValueError):
    """What is sealed for another folder than the one it is in may not be
    sealed for the folder it is in (sealed_for_readers_here)."""


def sealed_for_readers_here(db, team, key: Optional[str], folder: Optional[str]) -> bool:
    """Whether a folder or item in ``folder`` is sealed with ``key`` of a team
    folder it is not in, and may be sealed with the key of the folder it is
    in. OtherReaders where that would let a member read it who may not hold
    ``key``, a key of this account alone too (review 2 B1): only a move the
    user makes gives new readers."""
    found = team.dek_index.get(key) if team is not None else None
    target = team_folder_at_or_above(db, team, folder)
    if target is None and found is None or found is not None and found[0] == target:
        return False
    if widens(team, key, target):
        raise OtherReaders(SEALED_FOR_OTHERS)
    return True


def opens_whole(dek_mgr, row, key: str) -> bool:
    """Whether folder or item ``row``, held under ``key``, can be sealed again:
    it opens (both parts of an item), holds what a client reads and has a
    version left. A member with the server can make one of any content."""
    parts = [("encrypted_meta", BlobKind.NODE_META, NodeMeta)] if row_kind(row) == "node" else [
        ("encrypted_meta", BlobKind.ENTRY_META, EntryMeta), ("encrypted_data", BlobKind.ENTRY_DATA, EntryData)]
    try:
        return row["version"] < MAX_OBJECT_VERSION and all(
            isinstance(getattr(model.from_json(open_sealed(
                row[column], dek_mgr.unlock_dek(key), row["id"], row["version"], blob_kind, deleted=False)[0]),
                "name", ""), str)
            for column, blob_kind, model in parts)
    except (CryptoError, KeyError, ValueError, TypeError, AttributeError, RecursionError):
        return False


def row_kind(row) -> str:
    return "entry" if "encrypted_data" in row.keys() else "node"


def row_of(obj: dict, key: str) -> dict:
    """A pulled folder or item as its table row holds it."""
    payload, row = base64.b64decode(obj["payload"]), {"id": obj["id"], "version": obj["version"]}
    if obj["object_type"] == "node":
        return {**row, "encrypted_meta": payload, "dek_id": key}
    cut = 4 + int.from_bytes(payload[:4], "big")
    return {**row, "encrypted_meta": payload[4:cut], "encrypted_data": payload[cut:]}


def take_newer_contents(client, team, over: Optional[set[str]] = None) -> None:
    """At the end of a pull (sync_rekey._reseal_under_successors), before
    anything seals it again: the newer copy the pull refused where the server
    has it (OTHER_KEY_WRITES_META) replaces the contents held, so its writer's
    last edit goes along. The admin's second device moved Alice's folder while
    her edit of y landed: sealed again from the copy held here, y went out
    above her edit and nobody had it any more. One rule wherever y is held and
    whoever seals it next (the re-key, the way home, the re-seal, a queued
    change: _under_the_queued_change). Only what the server has outside the
    team folder of its key, by who may write in that one, under a key of it,
    that opens and that the server takes sealed again (r2-home review 2).
    ``over``: those alone, before a change goes above the copies refused of
    them (sync_push, a re-key's rebase, supersede_refused_folder_above): now,
    so wherever the copy is (review 3 B1)."""
    from .sync_writers import BELOW_REFUSED_WRITES_META

    if team is None:
        return
    db, dek_mgr = client._db, client._dek_mgr
    named = db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}  # a queued change of one is a conflict (rekey_trash)
    for object_id, obj in sorted((db.get_meta_json(OTHER_KEY_WRITES_META) or {}).items()):
        if over is not None and object_id not in over:
            continue
        table = "nodes" if obj["object_type"] == "node" else "entries"
        held = db.fetchone(f"SELECT *, {outbox.queued('t')} AS queued FROM {table} t WHERE id = ?", (object_id,))
        if held is None or ((held["base_version"] or 0) if held["queued"] else held["version"]) >= obj["version"]:
            continue
        made_on = _made_on(db, held) if held["queued"] else None
        key = header_key(row_of(obj, "")["encrypted_meta"])
        same = header_key((made_on or held)["encrypted_meta"]) in key_line(team, key)
        if not (same or held["queued"] and object_id not in named) or not opens_whole(dek_mgr, row_of(obj, key), key):
            continue
        if over is None and team_folder_at_or_above(db, team, obj.get("parent_ref")) == team.dek_index.get(key, (None,))[0]:
            continue  # there it waits for the folder above it, or is a named conflict
        row = row_of(obj, key)
        parts = [("encrypted_meta", BlobKind.NODE_META)] if table == "nodes" else [
            ("encrypted_meta", BlobKind.ENTRY_META), ("encrypted_data", BlobKind.ENTRY_DATA)]
        if stays_because([(row[column], kind) for column, kind in parts], object_id, row["version"],
                         row["version"] + 1, dek_mgr.unlock_dek(key)) is not None:
            continue  # taken into its key's folder, it would stay on the key a removed member holds (rekey_net)
        if held["queued"]:
            _under_the_queued_change(client, obj, row, held, made_on, same, parts)
            continue
        columns = [c for c in row if c not in ("id", "dek_id")]
        db.execute(f"UPDATE {table} SET {', '.join(f'{c} = ?' for c in columns)} WHERE id = ?",
                   (*(row[c] for c in columns), object_id))
        if table == "entries":
            db.execute("UPDATE entries SET dek_id = (SELECT id FROM deks WHERE id = ?) WHERE id = ?", (key, object_id))


def _made_on(db, held) -> Optional[dict]:
    """The copy the queued change ``held`` was made on, as a row (queued_base);
    None: not known here (it is new, or an older Sezam queued it), or a copy of
    the server's this device kept or built its own change over."""
    copy = queued_base.copy_of(db, held["id"])
    if copy is None or "server" in copy:
        return None
    return {"version": copy["version"], "encrypted_meta": copy["meta"], "encrypted_data": copy["data"]}


def _under_the_queued_change(client, obj: dict, newer: dict, held, made_on: Optional[dict], same: bool, parts) -> None:
    """A change of this device's waits for a server that holds ``newer``, a
    member's edit (take_newer_contents). Sent as it was, it went above that
    copy (sync_push, refused_server_copy) and the edit was gone from every
    device. It is built on that copy instead. A change that only sealed the
    same contents again (the folder was moved here, or by a pull), or only
    deletes, carries the newer contents. Otherwise the user's own contents go
    and the member's are in the item's history. So they do when the copy the
    change was made on is not of the edit's folder (not ``same``): it was sent
    from there, the answer was lost, and the member edited what arrived
    (review 1 B1). Not a conflict to settle: one stops every re-key of the
    folder, and who works with the server could make one at any time (D5 item 3)."""
    db, dek_mgr, object_id = client._db, client._dek_mgr, obj["id"]

    def plain(row) -> Optional[list[bytes]]:
        try:
            return [open_sealed(row[column], dek_mgr.unlock_dek(header_key(row[column])), object_id, row["version"], kind,
                                deleted=True)[0] for column, kind in parts]  # live or in the trash
        except (CryptoError, KeyError, ValueError):
            return None

    contents = plain(held)
    if contents is None and not same:
        return  # nothing of the user's to keep above it, and perhaps no edit of this item
    own = contents is not None and (not same or made_on is None or plain(made_on) != contents)
    logger.warning("A member changed %s while its folder was moved: %s", object_id,
                   "this device's own change goes above that one" if own else "that change goes along")
    keys = [header_key((newer if contents is None else held)[column]) for column, _kind in parts]
    if not own:
        contents = plain(newer)
    else:  # (a folder has no history: its name here goes)
        client._keep_replaced_fields(object_id, newer)
    version = max(held["version"], obj["version"]) + 1
    for (column, kind), key, content in zip(parts, keys, contents):
        db.execute(f"UPDATE {'entries' if len(parts) > 1 else 'nodes'} SET {column} = ?, version = ? WHERE id = ?", (
            encrypt(content, dek_mgr.unlock_dek(key), ulid_to_bytes(key), ulid_to_bytes(object_id),
                    version=version - held["is_deleted"], blob_kind=kind), version, object_id))
    client._set_base(object_id, obj["version"], obj["payload_hash"], parent=obj.get("parent_ref"))
    queued_base.follow(db, object_id, obj["object_type"], obj["version"], base64.b64decode(obj["payload"]),
                       obj.get("parent_ref"), obj.get("is_deleted"), obj["payload_hash"])


def moved_to_others(db, team, node_id: str, moved_from: Optional[str], name_key: Optional[str]
                    ) -> dict[str, Optional[str]]:
    """The folders for which the user's move of folder ``node_id`` names new readers, each with the team folder it
    is in now: it and those below it, unless that is the team folder they were in (``moved_from``) and the one its
    name was sealed for (``name_key``: a folder that waits is moved to where it is). All of a team folder that is
    moved itself, or with a folder above it, stays in it."""
    if team is None:
        return {}
    was_in = {team_folder_at_or_above(db, team, moved_from), (team.dek_index.get(name_key) or (None,))[0]}
    folders = [row["id"] for row in db.fetchall(
        "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT n.id FROM nodes n JOIN t ON n.parent_id = t.id) "
        "SELECT id FROM t", (node_id,))]
    now_in = {folder: team_folder_at_or_above(db, team, folder) for folder in folders}
    return {folder: target for folder, target in now_in.items() if was_in != {target} and target not in folders}


def take_strays_along(db, dek_mgr, team, node_id: str, to_others: dict[str, Optional[str]]) -> None:
    """The user moved folder ``node_id`` (``to_others``: moved_to_others): what it
    holds under a key of a team folder it is not in goes along, sealed again
    with the key of the folder it is in, where the move changed the team
    folder that one is in. Inside the caller's transaction, after
    reseal_moved_subtree.

    An item another device's move left on its old key is noted as one with a
    key of its own, and the move left it there: every edit in the new place,
    also the account's own folder, was sealed for the readers of the old one
    (review 1 B2). A move that leaves a folder in the team folder it was in
    names no new readers: what waits there for a move of its own stays as it
    is. So does all of a team folder that is moved itself, or with a folder
    above it (review 3 B1: y, waiting in Ops, went out for Ops's readers when
    the admin only moved Ops)."""
    from .personal_root import _resealer

    for folder, target in to_others.items():
        new_key = db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
        for kind, table, parent, columns in (("node", "nodes", "parent_id", ("encrypted_meta",)),
                                             ("entry", "entries", "node_id", ("encrypted_meta", "encrypted_data"))):
            for row in db.fetchall(f"SELECT id, {', '.join(columns)}, version FROM {table} "
                                   f"WHERE {parent} = ? AND is_deleted = 0", (folder,)):
                key = header_key(row["encrypted_meta"])
                if key == new_key or target is None and key not in team.dek_index:
                    continue
                if not opens_whole(dek_mgr, row, key):
                    logger.warning("%s, moved with folder %s, does not open: it stays as it is", row["id"], node_id)
                    continue
                reseal = _resealer(dek_mgr.unlock_dek(key), dek_mgr.unlock_dek(new_key), new_key)
                kinds = (BlobKind.NODE_META,) if kind == "node" else (BlobKind.ENTRY_META, BlobKind.ENTRY_DATA)
                sealed = [reseal(row[column], row["id"], row["version"], False, blob_kind)
                          for column, blob_kind in zip(columns, kinds)]
                outbox.queue_write(db, row["id"])
                db.execute(
                    f"UPDATE {table} SET {', '.join(f'{column} = ?' for column in columns)}, version = ?"
                    f"{', dek_id = NULL' if kind == 'entry' else ''} WHERE id = ?",
                    (*sealed, row["version"] + 1, row["id"]),
                )
