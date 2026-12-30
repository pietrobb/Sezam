"""No single item stops a removal or the re-key after it (DECISIONS.md D5, item 3).

A re-key is the new keys, their envelopes and the team log's record. Its items
ride along, but an item is content, and content comes from anyone who may (or
once might) write there. Red on 298a1b4: an item its writer had moved into her
own folder, one that does not open, one at the last version the server takes
or over its size once sealed again made the batch fail on every push, so a
removed member's folder kept the key they hold.

Two rules, whatever is wrong with the item:

- An item that cannot be sealed again (``stays_because``) stays as it is on the
  key it names. ``_reseal_under_successors`` tries it again with every push and
  names it (``stay_lines``: 'sezam revoke', 'push', 'status' and the GUI).
  A folder does not stay: on the old key every device that does not hold it yet
  refuses it with all that is in it. That pass seals it with its id for a name
  (``named_by_id``), as the page does, and it is named until it is renamed.
- A batch the server still refuses for its items alone, after the pull and the
  rebase had their chance, goes out without them (``items_go_alone``). The
  items stay queued as they are and follow as ordinary changes, each judged by
  itself. Refused for anything else (a key, an envelope, a record), it stops as
  before: a server that lies here gets what it gets by refusing.
"""

from __future__ import annotations

from typing import Optional, Sequence, Union

from nacl.exceptions import CryptoError

from ..crypto.aead import HEADER_SIZE, TAG_SIZE, BlobKind, encrypt
from ..crypto.padding import padded_size
from ..models import NodeMeta, ulid_to_bytes
from . import pending_states
from .sealed import MAX_OBJECT_VERSION, open_sealed
from .sync_common import _payload_len, logger
from .sync_limits import payload_too_large

# In the pending batch: its folders and entries follow it as ordinary changes.
ITEMS_ALONE = "items_alone"
STAY_META = "items_left_on_an_old_key"


def stays_because(
    parts: Sequence[tuple[bytes, BlobKind]], object_id: str, version: int, new_version: int,
    key: bytes, *, deleted: bool = False,
) -> Optional[str]:
    """Why the item (its blobs, sealed under ``key`` at ``version``) is not
    sealed again for ``new_version``; None when it can be."""
    if new_version > MAX_OBJECT_VERSION:
        return "it is at the last version the server takes; copy its content into a new one"
    size = 4 * (len(parts) - 1)  # an entry's length prefix
    for blob, kind in parts:
        try:
            plain = open_sealed(blob, key, object_id, version, kind, deleted=deleted)[0]
            size += HEADER_SIZE + padded_size(2 + len(plain)) + TAG_SIZE
        except (CryptoError, ValueError):
            return "it does not open with the key it names; " + (
                "rename the folder" if len(parts) == 1 else "delete it or make it again")
    if payload_too_large(size):
        return "it is over the server's 1 MiB limit per item; shorten it or split it"
    return None


def named_by_id(stay: dict, row, key_id: str, key: bytes, new_version: int) -> Optional[bytes]:
    """The blob to seal again for folder ``row`` when its own cannot be: its id
    for a name, under the key and version it has now. None at the last version."""
    if MAX_OBJECT_VERSION < new_version:
        return None
    stay[row["id"]] = new_version
    return encrypt(
        NodeMeta(name=f"({row['id']})").to_json(), key, ulid_to_bytes(key_id), ulid_to_bytes(row["id"]),
        row["version"], BlobKind.NODE_META,
    )


def never_taken(obj: dict) -> bool:
    """A folder or entry no push can bring to the server as it is."""
    return payload_too_large(_payload_len(obj)) or obj["version"] > MAX_OBJECT_VERSION


def _items(db, batch: dict) -> set[str]:
    return {
        object_id for object_id in batch.get("object_ids") or []
        if any(db.fetchone(f"SELECT 1 FROM {table} WHERE id = ?", (object_id,)) for table in ("nodes", "entries"))
    }


def unit_ids(db, batch: dict) -> set[str]:
    """The ids the pending batch sends as one atomic unit."""
    ids = set(batch.get("object_ids") or [])
    return ids - _items(db, batch) if batch.get(ITEMS_ALONE) else ids


def only_items(db, refused: set[str]) -> bool:
    """Whether the server ``refused`` nothing of the pending re-key but items
    that rode in it (one that names others is not asked again without end)."""
    batch = pending_states.rekey_batch(db)
    return bool(refused) and refused <= _items(db, batch) and not batch.get(ITEMS_ALONE)


def items_go_alone(db) -> bool:
    """Let the pending re-key's items follow it instead of riding in it. False
    when they do already."""
    batch = pending_states.rekey_batch(db)
    if not batch.get("dek_map") or batch.get(ITEMS_ALONE):
        return False
    with db.transaction():
        pending_states.set_rekey_batch(db, {**batch, ITEMS_ALONE: True})
    logger.warning("The re-key goes out without its items; they follow one by one")
    return True


def note_stay(db, stay: dict[str, Union[str, int]]) -> None:
    """The items the last push left on an old key: {id: why}, and the folders
    named by their id: {id: the version that has it}. In its transaction."""
    for folder, version in (db.get_meta_json(STAY_META) or {}).items():
        if db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND version = ?", (folder, version)):
            stay.setdefault(folder, version)
    if stay != (db.get_meta_json(STAY_META) or {}):
        db.set_meta_json(STAY_META, stay)


def stay_lines(db) -> list[str]:
    """What to tell the admin: which item stays on an old key, why, what to do."""
    return [
        f"The name of folder {object_id} did not open, so it is called '({object_id})' now: rename the folder."
        if isinstance(why, int) else
        f"Item {object_id} stays on its folder's old key, which a removed member may hold: {why}."
        for object_id, why in sorted((db.get_meta_json(STAY_META) or {}).items())
    ]


def as_the_server_has_it(db, object_id: str, edit: dict) -> None:
    """Before a held edit comes back as a conflict: the batch's copy of the
    item did not go with it, so the server still holds the one the rebase saw."""
    batch = pending_states.rekey_batch(db)
    if edit.get("server") and batch and object_id not in unit_ids(db, batch):
        version, meta, data = edit["server"]
        table, column = ("nodes", "") if data is None else ("entries", ", encrypted_data = ?")
        db.execute(
            f"UPDATE {table} SET version = ?, encrypted_meta = ?{column} WHERE id = ?",
            (version, bytes.fromhex(meta), *([] if data is None else [bytes.fromhex(data)]), object_id),
        )
