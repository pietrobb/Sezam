"""Pull: what lost its folder or the server no longer serves.

Part of SyncClient (sync_client.py); split out of sync_pull.py without a
change of behaviour when R11-P0-4 grew it past the module limit.
"""

from __future__ import annotations

from ..crypto.aead import parse_envelope
from ..models import bytes_to_ulid
from . import outbox, pending_states, sync_core
from .sync_common import DETACHED_DEKS_META, REATTACHED_META, logger


def not_served(rows: list, served: set) -> list[str]:
    """Of the folders and items held (``rows``), those a list from 0 left out:
    the core decides (pull.rs not_served, tests/vectors/not_served.json)."""
    held = [{"id": r["id"], "object_type": r["object_type"], "queued": bool(r["queued"]),
             "is_deleted": bool(r["is_deleted"]), "confirmed": bool(r["confirmed"])} for r in rows]
    return sync_core.call("not_served", held=held, served=sorted(served))


class OrphansMixin:
    """SyncClient methods: orphaned keys and objects after a pull."""

    def _mark_not_served(self, served: set) -> None:
        """After a 410, the folders and items the server held once and left
        out of its list from 0. R12-N1 (review 12 of d70aba5): that list is
        unsigned and proves no delete (a server left items out and the device
        deleted them, history and folders too). They stay as they are and
        'sezam status' names them; deleted on another device meanwhile, the
        user deletes them here."""
        rows = [
            row for table, kind in (("entries", "entry"), ("nodes", "node")) for row in self._db.fetchall(
                f"SELECT t.id, '{kind}' AS object_type, {outbox.queued('t')} AS queued, t.is_deleted, "
                f"EXISTS (SELECT 1 FROM object_server_seq s WHERE s.object_id = t.id) AS confirmed "
                f"FROM {table} t"
            )
        ]
        missing = set(not_served(rows, served))
        if missing:
            pending_states.note_not_served(self._db, missing)
            logger.warning(
                "The server's list from 0 left out %d object(s) this device holds; kept "
                "('sezam status')", len(missing))

    def _detach_orphan_deks(self) -> None:
        """Unbind DEKs whose folder no longer exists locally.

        After tombstone GC the server drops a deleted folder's node but keeps
        its DEK, whose parent_ref still names the folder; binding it would
        break the deks.node_id foreign key and abort the whole sync. The DEK
        remembers its folder: another device may bring the folder back, and
        the server does not send the DEK again then (stateful test SM59).
        """
        orphans = self._db.fetchall(
            "SELECT id, node_id FROM deks WHERE node_id IS NOT NULL "
            "AND scope != 'tier2' AND node_id NOT IN (SELECT id FROM nodes)"
        )
        if orphans:
            detached = dict(self._db.get_meta_json(DETACHED_DEKS_META) or {})
            detached.update({row["id"]: row["node_id"] for row in orphans})
            self._db.set_meta_json(DETACHED_DEKS_META, detached)
        self._db.execute(
            "UPDATE deks SET node_id = NULL WHERE node_id IS NOT NULL "
            "AND node_id NOT IN (SELECT id FROM nodes)"
        )

    def _reattach_orphans(self) -> None:
        """Hang what lost its folder below the root (review d150605 #1).

        A server before that fix let a live item stay below a deleted folder
        and then collected the folder's tombstone. The orphan broke the parent
        foreign key of every new device and full resync, and nobody could see
        it to delete it. It now shows below the root; an entry keeps the DEK
        its header names, so it still opens.

        Stateful test SM51: the move is local and keeps the version. A copy
        kept by a full resync after a restore went out at that version with
        the root as parent - another write than the one it copies, which the
        server refused from its writer on every push (the blob hash, all the
        writer compares, is the same). Once the folder is back, the item
        moves back to it while the version is still the one it had.
        """
        moved = self._db.get_meta_json(REATTACHED_META) or {}
        for obj_id, (kind, parent, version) in list(moved.items()):
            table, column = ("nodes", "parent_id") if kind == "node" else ("entries", "node_id")
            row = self._db.fetchone(
                f"SELECT version, is_deleted, base_version, base_parent, {outbox.queued(table)} AS queued "
                f"FROM {table} WHERE id = ?", (obj_id,)
            )
            folder = self._db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (parent,))
            if row is None or row["version"] != version:
                del moved[obj_id]
            elif not row["queued"] and row["base_version"] == version and row["base_parent"] is not None \
                    and (row["base_parent"] or None) != parent:
                # Stateful run p518 (second_admin): a folder made here below one
                # then collected was new to the server, which took it at that
                # version below the root. Moved back, this device held another
                # copy of the server's version for good (the settle diverged).
                del moved[obj_id]
            elif folder is not None and (row["is_deleted"] or not folder["is_deleted"]):
                self._db.execute(f"UPDATE {table} SET {column} = ? WHERE id = ?", (parent, obj_id))
                self._push_cache.pop(obj_id, None)
                del moved[obj_id]
        orphan_nodes = self._db.fetchall(
            "SELECT id, parent_id, version FROM nodes WHERE parent_id IS NOT NULL "
            "AND parent_id NOT IN (SELECT id FROM nodes)"
        )
        orphan_entries = self._db.fetchall(
            "SELECT id, node_id, version, encrypted_meta FROM entries "
            "WHERE node_id NOT IN (SELECT id FROM nodes)"
        )
        for row in orphan_nodes:
            moved.setdefault(row["id"], ["node", row["parent_id"], row["version"]])
        for row in orphan_entries:
            moved.setdefault(row["id"], ["entry", row["node_id"], row["version"]])
        self._db.set_meta_json(REATTACHED_META, moved)
        if not orphan_nodes and not orphan_entries:
            return
        root = self._db.get_meta("root_node_id")
        if not root or not self._db.fetchone(
            "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (root,)
        ):
            row = self._db.fetchone(
                "SELECT id FROM nodes WHERE parent_id IS NULL AND is_deleted = 0 "
                "ORDER BY id LIMIT 1"
            )
            if row is None:
                raise RuntimeError(
                    "The server holds items whose folder is gone and this vault "
                    "has no root folder to show them in"
                )
            root = row["id"]
        for row in orphan_nodes:
            self._db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (root, row["id"]))
        for row in orphan_entries:
            try:
                dek_id = bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)
            except (ValueError, TypeError):
                dek_id = None
            if dek_id and not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):
                dek_id = None
            self._db.execute(
                "UPDATE entries SET node_id = ?, dek_id = COALESCE(?, dek_id) WHERE id = ?",
                (root, dek_id, row["id"]),
            )
        logger.warning(
            "Server held %d folder(s) and %d entr(ies) whose parent folder is gone; "
            "they are shown below the root folder",
            len(orphan_nodes), len(orphan_entries),
        )
