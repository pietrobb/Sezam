"""Local edits a rebased re-key held: back as conflicts once the batch lands, or into history.

Split from sync_rekey.py (review d615826 R6-H, MAX_LINES)."""

from __future__ import annotations

import hashlib
import json
import struct
import time

from nacl.exceptions import CryptoError

from ..crypto.aead import BlobKind, encrypt, parse_envelope
from ..models import EntryMeta, bytes_to_ulid, new_ulid, ulid_to_bytes
from . import outbox, pending_states
from .rekey_net import as_the_server_has_it, unit_ids
from .sealed import open_sealed
from .sync_common import logger


class HeldEditsMixin:
    """Local edits a rebased re-key held: back as conflicts once the batch lands, or into history."""

    def _archive_held_edit(self, entry_id: str, edit: dict) -> None:
        """Keep a held entry edit that is not coming back as the local copy in
        the entry's local history, under the key it was sealed with."""
        if edit["kind"] != "entry" or "data" not in edit:
            return
        blob = bytes.fromhex(edit["data"])
        raw_dek_id = parse_envelope(blob).dek_id
        dek_id = bytes_to_ulid(raw_dek_id)
        dek = self._dek_mgr.unlock_dek(dek_id)
        plain = open_sealed(
            blob, dek, entry_id, int(edit["version"]), BlobKind.ENTRY_DATA, deleted=bool(edit.get("is_deleted")))[0]
        if edit.get("named"):
            meta = EntryMeta.from_json(open_sealed(
                bytes.fromhex(edit["named"]), dek, entry_id, int(edit["version"]), BlobKind.ENTRY_META,
                deleted=bool(edit.get("is_deleted")))[0])
            plain = json.dumps({**json.loads(plain), "was_named": {"name": meta.name, "tags": meta.tags}}).encode()
        snapshot_id = new_ulid()
        self._db.execute(
            "INSERT INTO entry_history (id, entry_id, encrypted_snapshot, dek_id, changed_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                snapshot_id, entry_id,
                encrypt(
                    plain, dek, raw_dek_id, ulid_to_bytes(snapshot_id), version=1,
                    blob_kind=BlobKind.HISTORY_SNAPSHOT, enable_padding=True,
                ),
                dek_id, int(time.time() * 1000),
            ),
        )
        logger.warning("Kept the replaced fields of %s in its history", entry_id)

    def _keep_replaced_fields(self, entry_id: str, row, deleted: bool = False) -> bool:
        """The fields of the held item ``row``, which a pulled copy takes to
        another folder, stay in its history (vault/misplaced.py): 'sezam
        history' shows and restores them. A copy that does not open here (a
        folder this account lost) leaves none: False. Its name and tags stay
        with them when both of us deleted it."""
        if self._dek_mgr is None:
            return False
        try:
            self._archive_held_edit(entry_id, {
                "kind": "entry", "data": bytes(row["encrypted_data"]).hex(), "version": row["version"],
                "is_deleted": deleted, "named": bytes(row["encrypted_meta"]).hex() if deleted else None,
            })
        except (CryptoError, KeyError, ValueError):
            logger.info("The copy of %s replaced here does not open; nothing goes into its history", entry_id)
            return False
        return True

    def _keep_typed_before_delete(self, obj: dict, row, typed: bool) -> bool:
        """A colleague and I deleted ``obj``, and the server's delete takes the
        place of mine. What I had ``typed`` into the item before (fields, name,
        tags) goes to its older versions first; False when it does not open here (then the user
        is asked). In the pull's transaction."""
        is_node = obj["object_type"] == "node"  # a folder has no history: its name here goes
        if typed and not is_node and not self._keep_replaced_fields(obj["id"], row, deleted=True):
            return False
        self._db.execute(f"UPDATE {'nodes' if is_node else 'entries'} SET version = 0 WHERE id = ?", (obj["id"],))
        self._db.execute("DELETE FROM sync_conflicts WHERE object_id = ?", (obj["id"],))
        return True

    def _restore_held_edits(self, held: dict, resp: dict) -> None:
        """Bring back the local edits a rebased re-key held, as conflicts (M1).

        Runs in the transaction that marks the landed batch clean. The copy the
        server now has becomes the conflict shadow; the held edit is sealed at
        the same version, so it is not pushed over the other device's change
        until the user picks one (resolve_conflict).
        """
        commit_seqs = {acc["id"]: acc.get("commit_seq") for acc in resp.get("accepted", [])}
        for object_id, edit in held.items():
            is_node = edit["kind"] == "node"
            table = "nodes" if is_node else "entries"
            parent_column = "parent_id" if is_node else "node_id"
            as_the_server_has_it(self._db, object_id, edit)
            row = self._db.fetchone(
                f"SELECT {parent_column} AS parent, encrypted_meta, "
                + ("" if is_node else "encrypted_data, ")
                + f"version, is_deleted FROM {table} WHERE id = ?",
                (object_id,),
            )
            # SM41: the batch took the server's delete of a folder edited here
            # (SM63: a dropped re-key, of any item).
            server_deleted = bool(edit.get("server_deleted")) and row is not None
            if row is not None and row["is_deleted"] and not server_deleted:
                row = None
            if row is None:
                # Deleted here meanwhile (review e4cd15a S1): the delete
                # stands, the held edit is kept in the entry's history (trash
                # restore brings both back).
                self._archive_held_edit(object_id, edit)
                continue
            version = row["version"]
            payload = bytes(row["encrypted_meta"])
            if not is_node:
                payload = struct.pack(">I", len(payload)) + payload + bytes(row["encrypted_data"])
            self._db.execute(
                "INSERT OR REPLACE INTO sync_conflicts "
                "(object_id, object_type, local_version, server_version, server_payload, "
                "server_parent_ref, server_is_deleted, server_payload_hash, "
                "server_commit_seq, detected_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    # Stateful test SM73: what the batch sent, not what the
                    # rebase saw - a folder deleted there that holds unsent work
                    # went back live, and 'Use server' then deleted it here only.
                    object_id, edit["kind"], version, version, payload, row["parent"],
                    int(bool(row["is_deleted"])),
                    hashlib.sha256(payload).hexdigest(), commit_seqs.get(object_id),
                    int(time.time() * 1000),
                ),
            )
            if edit.get("deleted") and "meta" not in edit:
                # The local copy is the delete; the server copy's blobs stay
                # (a tombstone's blobs are read at or below its version).
                outbox.queue_write(self._db, object_id)
                self._db.execute(f"UPDATE {table} SET is_deleted = 1 WHERE id = ?", (object_id,))
                continue

            def reseal(blob_hex: str, kind: BlobKind) -> bytes:
                blob = bytes.fromhex(blob_hex)
                dek_id = parse_envelope(blob).dek_id
                dek = self._dek_mgr.unlock_dek(bytes_to_ulid(dek_id))
                # A held delete's blobs are sealed at or below its version (R16-N23).
                plain = open_sealed(
                    blob, dek, object_id, int(edit["version"]), kind, deleted=bool(edit.get("deleted")),
                )[0]
                dek_id, dek = self._successor_dek(
                    dek_id, dek, (edit["parent"] or object_id) if is_node else edit["parent"]
                )
                return encrypt(
                    plaintext=plain, dek=dek, dek_id=dek_id,
                    object_id=ulid_to_bytes(object_id), version=version, blob_kind=kind,
                )

            # A held delete that carries its own change stays a delete, with it.
            deleted = int(bool(edit.get("deleted")))
            outbox.queue_write(self._db, object_id)
            if is_node:
                self._db.execute(
                    "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, "
                    "is_deleted = ? WHERE id = ?",
                    (edit["parent"], reseal(edit["meta"], BlobKind.NODE_META), deleted, object_id),
                )
            else:
                self._db.execute(
                    "UPDATE entries SET node_id = ?, encrypted_meta = ?, encrypted_data = ?, "
                    "is_deleted = ? WHERE id = ?",
                    (
                        edit["parent"], reseal(edit["meta"], BlobKind.ENTRY_META),
                        reseal(edit["data"], BlobKind.ENTRY_DATA), deleted, object_id,
                    ),
                )
        if held:
            self._resolve_entry_deks()

    def _close_landed_rekey(self, pending: dict) -> None:
        object_ids = unit_ids(self._db, pending)  # items sent alone go out still
        rekeyed_versions = pending.get("rekeyed_versions") or {}
        self._db.begin()
        try:
            for object_id in object_ids:
                for table, apply in (("nodes", self._apply_node), ("entries", self._apply_entry)):
                    row = self._db.fetchone(
                        f"SELECT version, {outbox.queued(table)} AS queued FROM {table} "
                        "WHERE id = ?",
                        (object_id,),
                    )
                    if row is None or not row["queued"]:
                        continue
                    if rekeyed_versions.get(object_id) != row["version"]:
                        continue  # edited here since: an ordinary unsent change
                    shadow = self._db.fetchone(
                        "SELECT server_version, server_payload, server_parent_ref, "
                        "server_is_deleted FROM sync_conflicts WHERE object_id = ?",
                        (object_id,),
                    )
                    if shadow is None:
                        # The server holds the batch's copy: it is this device's write.
                        outbox.drop_write(self._db, object_id)
                        self._set_base(object_id, *self._base(object_id), own=True)
                        continue
                    # Changed elsewhere on top of the batch: that copy is current.
                    outbox.drop_write(self._db, object_id)
                    self._db.execute(
                        f"UPDATE {table} SET version = 0 WHERE id = ?", (object_id,)
                    )
                    apply(
                        object_id, shadow["server_parent_ref"], bytes(shadow["server_payload"]),
                        shadow["server_version"], shadow["server_is_deleted"],
                    )
                    self._db.execute("DELETE FROM sync_conflicts WHERE object_id = ?", (object_id,))
                outbox.sent(self._db, outbox.ENVELOPE, object_id)
            self._restore_held_edits(pending.get("held_edits") or {}, {})
            pending_states.clear_rekey_batch(self._db)
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise
        self._push_cache.clear()
        logger.warning("The pending re-key had reached the server; closed as sent")
