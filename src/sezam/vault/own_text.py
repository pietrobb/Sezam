"""My own unsent text opens with the key its header names (package 3.2, the reading rule).

A folder can get a new key, or the team log can take a right away, while
something typed here waits to be sent. The usual way to a key asks the log
(DEKManager.unlock_dek), and the text no longer opened: a list left it out
without a word, and it could not be typed on. Now a kept key opens it
(key_store: every key this device ever opened; who writes an unsent change
keeps its key in the same transaction). It opens what was typed here and the
copy it was made on, to compare them, and nothing else: a folder or item that
waits in the queue and carries nothing typed stays as shut as the log says.

For reading. What leaves this device is sealed with a key from the usual
place. Only text that is typed on while that key is not here lies on under the
key it lay under before (crud.update_entry, rename_node).
"""

from __future__ import annotations

from typing import NamedTuple, Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import BlobKind
from ..teamlog import TeamLogError
from . import key_store, outbox, pending_states, queued_base
from .misplaced import header_key
from .schema import row_payload_hash
from .sealed import open_sealed
from .team_log_state import TeamLogMismatch

# What the usual way to a key, or a blob it does not open, answers with.
NOT_OPENED = (CryptoError, KeyError, ValueError, TeamLogMismatch, TeamLogError)


class OwnText(NamedTuple):
    """A folder or item opened: the key it lies under, and what it says."""

    dek_id: str
    dek: bytearray
    text: dict  # BlobKind -> plaintext


def own_text(dek_mgr, object_id: str) -> Optional[OwnText]:
    """Folder or item ``object_id`` as it was typed here and not sent yet;
    None when it is none, or no kept key opens it."""
    return typed(dek_mgr, object_id)[1]


def typed(dek_mgr, object_id: str) -> tuple[bool, Optional[OwnText]]:
    """Whether unsent folder or item ``object_id`` carries something typed
    here (text, a folder, a delete), and what it says; no text: no kept key
    opens it, and then it counts as typed."""
    db = dek_mgr._db
    row = unsent_row(db, object_id)
    if row is None:
        return False, None
    base = (row["base_version"], row["base_hash"])
    made_from = queued_base.made_from(db, object_id, base)
    same_place = made_from is not None and all(
        (made_from[k] or None) == (row[k] or None) for k in ("parent", "is_deleted"))
    if (row["version"], row_payload_hash(row["meta"], row["data"])) == base and (
            made_from is None or same_place or _hung_here(db, row, made_from)):
        return False, None  # queued for another reason: nothing typed in it
    mine = opened(dek_mgr, object_id, row)
    if mine is not None and same_place:
        theirs = opened(dek_mgr, object_id, made_from)
        if theirs is not None and theirs.text == mine.text:
            return False, None  # only sealed again here
    return True, mine


def _hung_here(db, row, made_from) -> bool:
    """A pull put it below the root, for the folder it was in is gone (_reattach_orphans): nobody moved it."""
    return (made_from["is_deleted"], row["parent"]) == (row["is_deleted"], db.get_meta("root_node_id")) and (
        db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (made_from["parent"],)) is None)


def for_the_sender(db, dek_mgr) -> set[str]:
    """The unsent folders and items that carry something typed (a delete goes
    with the copy it was made on): no place but the sender gives them another
    key or folder (sync_send.py). Without what a waiting re-key names, which
    goes out with it."""
    batch = pending_states.rekey_batch(db).get("object_ids") or []
    return {row["id"] for table in ("nodes", "entries") for row in db.fetchall(
        f"SELECT id FROM {table} t WHERE {outbox.queued('t')}")
        if row["id"] not in batch and typed(dek_mgr, row["id"])[0]}


def unsent_row(db, object_id: str):
    """The folder or item with a queued write as it lies here; None: it is none."""
    return db.fetchone(
        "SELECT encrypted_meta AS meta, NULL AS data, parent_id AS parent, version, is_deleted, base_version, "
        f"base_hash FROM nodes WHERE id = ? AND {outbox.queued('nodes')}", (object_id,)) or db.fetchone(
        "SELECT encrypted_meta AS meta, encrypted_data AS data, node_id AS parent, version, is_deleted, base_version, "
        f"base_hash FROM entries WHERE id = ? AND {outbox.queued('entries')}", (object_id,))


def opened(dek_mgr, object_id: str, row) -> Optional[OwnText]:
    """The unsent change ``row``, or the copy it was made on, by the reading
    rule; None: no kept key opens it."""
    dek_id = header_key(row["meta"])
    for dek in key_store.kept_keys(dek_mgr, dek_id) if dek_id else ():
        try:
            return OwnText(dek_id, dek, open_row(object_id, row, dek))
        except CryptoError:
            continue
    return None


def open_row(object_id: str, row, dek) -> dict:
    """What a folder's or item's row says, opened with ``dek``."""
    blobs = {BlobKind.NODE_META: row["meta"]} if row["data"] is None else {
        BlobKind.ENTRY_META: row["meta"], BlobKind.ENTRY_DATA: row["data"]}
    return {kind: open_sealed(blob, dek, object_id, row["version"], kind, deleted=bool(row["is_deleted"]))[0]
            for kind, blob in blobs.items()}
