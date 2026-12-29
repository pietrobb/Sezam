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
from . import key_store, outbox, queued_base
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
    db = dek_mgr._db
    row = db.fetchone(
        "SELECT encrypted_meta AS meta, NULL AS data, parent_id AS parent, version, is_deleted, base_version, "
        f"base_hash FROM nodes WHERE id = ? AND {outbox.queued('nodes')}", (object_id,)) or db.fetchone(
        "SELECT encrypted_meta AS meta, encrypted_data AS data, node_id AS parent, version, is_deleted, base_version, "
        f"base_hash FROM entries WHERE id = ? AND {outbox.queued('entries')}", (object_id,))
    if row is None or (row["version"], row_payload_hash(row["meta"], row["data"])) == (
            row["base_version"], row["base_hash"]):
        return None  # confirmed, or queued for another reason: nothing typed in it
    mine = _opened(dek_mgr, object_id, row)
    if mine is None:
        return None
    made_from = queued_base.made_from(db, object_id, (row["base_version"], row["base_hash"]))
    if made_from is not None and all((made_from[k] or None) == (row[k] or None) for k in ("parent", "is_deleted")):
        theirs = _opened(dek_mgr, object_id, made_from)
        if theirs is not None and theirs.text == mine.text:
            return None  # only sealed again here
    return mine


def _opened(dek_mgr, object_id: str, row) -> Optional[OwnText]:
    blobs = {BlobKind.NODE_META: row["meta"]} if row["data"] is None else {
        BlobKind.ENTRY_META: row["meta"], BlobKind.ENTRY_DATA: row["data"]}
    dek_id = header_key(row["meta"])
    for dek in key_store.kept_keys(dek_mgr, dek_id) if dek_id else ():
        try:
            return OwnText(dek_id, dek, {
                kind: open_sealed(blob, dek, object_id, row["version"], kind, deleted=bool(row["is_deleted"]))[0]
                for kind, blob in blobs.items()})
        except CryptoError:
            continue
    return None
