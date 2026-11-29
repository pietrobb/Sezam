"""Member re-key batches: close, rebase and reseal after removals.

Part of SyncClient (sync_client.py); split out without a change of behaviour.
"""

from __future__ import annotations

import struct
from typing import Optional, Union

from nacl.exceptions import CryptoError

from ..crypto.aead import BlobKind, decrypt, encrypt, parse_envelope
from ..models import bytes_to_ulid, new_ulid, ulid_to_bytes
from . import oplock, outbox, pending_states, sync_core
from .rekey_abandon import (
    HELD_OWN_ENVELOPES_META,
    OWN_LOCAL_ENVELOPES_META,
    abandon_pending_rekey,
    superseded_rekey,
)
from .schema import row_payload_hash
from .sealed import open_sealed

from .sync_common import (
    current_folder_key,
    logger,
    queued_for_removal,
    reseal_key_row,
    vouched_access_level,
)
from .sync_writers import REFUSED_COPIES_META
from .team_log_local import local_team_state, projected_team_state
from .team_log_state import log_read_once, rekey_waiting_for_log_key

# Last team-log seq whose member.keys records this device sealed keys for.
ROTATION_SEALED_META = "team_rotation_sealed_seq"

# Same as server/app/routers/sync_held.py MAX_HELD_IDS.
HELD_IDS_PER_REQUEST = 200

# This account's own envelopes a pulled re-key withdrew, kept here until this
# device's own items sealed with their key are sealed again on the new one.

# Unsent, or this device's own write the server holds (SM28).
_MINE = (
    "(EXISTS (SELECT 1 FROM outbox o WHERE o.kind = 'write' AND o.object_id = {t}.id) "
    "OR EXISTS (SELECT 1 FROM object_sent_version s "
    "WHERE s.object_id = {t}.id AND s.version = {t}.version))"
)


class FolderKeyNotHeld(RuntimeError):
    """An item's folder has a key this device does not hold yet: it waits."""


class RekeyMixin:
    """SyncClient methods: member re-key batches: close, rebase and reseal after removals."""

    def rekey_batch_on_server(self, pending: dict) -> bool:
        """Did the pending re-key batch land? The one check every path asks.

        The batch is atomic and its new DEK ids are this device's own, sent
        nowhere else, so the server holding one of them proves all of it is
        there. Only the server can say: the reply may be lost, and a pull, a
        conflict copy or 'pushed_dek_versions' may all be missing or wiped
        (a restore, a reseed). Before, three local checks answered, and each
        path asked a different one (stateful tests SM25, SM77, SM84, nightly
        782dde8); abandon-rekey undid a batch the server held when none of
        them had a trace (capability run 437, nightly run 44891798136).
        A server that cannot be reached raises: the caller does not guess.
        """
        new_ids = sorted(set((pending.get("dek_map") or {}).values()))
        # The server takes HELD_IDS_PER_REQUEST ids a request; a member with
        # more folders than that made every push raise 422 (capability run 439).
        for start in range(0, len(new_ids), HELD_IDS_PER_REQUEST):
            chunk = new_ids[start:start + HELD_IDS_PER_REQUEST]
            reply = self._request("POST", "/api/objects/held", {"ids": chunk}, auth=True) or {}
            if any(
                obj.get("id") in chunk and obj.get("object_type") == "dek" and not obj.get("is_deleted")
                for obj in reply.get("objects") or []
            ):
                return True
        return False

    @oplock.held
    def close_rekey_if_landed(self) -> bool:
        """Close a pending re-key the server already took (its reply was lost):
        held edits come back as conflicts, the rest goes out as ordinary
        changes, and the member stays removed."""
        pending = pending_states.rekey_batch(self._db)
        if not pending or not self.rekey_batch_on_server(pending):
            return False
        self._close_landed_rekey(pending)
        return True

    def _close_landed_rekey(self, pending: dict) -> None:
        object_ids = set(pending.get("object_ids") or [])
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
        except Exception:
            self._db.rollback()
            raise
        self._push_cache.clear()
        logger.warning("The pending re-key had reached the server; closed as sent")

    def _rekey_batch_conflict(self, exc: Exception) -> dict:
        """R16-Z SM26c: wait for a folder key the log moved on to, or raise."""
        waits = rekey_waiting_for_log_key(self._db, self.team_state(), pending_states.rekey_batch(self._db))
        if waits is None:
            raise RuntimeError(
                "Atomic re-key batch conflict; it stays pending for the next sync "
                "(if it keeps failing: 'sezam abandon-rekey')"
            ) from exc
        logger.warning(waits["message"])
        return {"accepted": [], "conflicts": [], "rekey_waits": waits}

    def _rebase_pending_rekey(self) -> None:
        """Carry a refused member re-key over what the server holds now.

        Runs right after a pull. A server copy still sealed with a revoked DEK
        is re-sealed with its replacement one version above the server's (the
        server's content wins in the batch; a local edit of it is held and
        becomes a conflict after the batch landed). A copy the other
        device deleted or moved out under another key is taken over and leaves
        the batch. Objects and envelopes that reached the re-keyed folders
        under a revoked DEK since the re-key join it; anything else sealed
        with an unknown key inside them stops the re-key (fail closed).
        """
        # Stateful tests SM25, SM84: the batch landed with its reply lost;
        # resent, it is refused for good.
        if self.close_rekey_if_landed():
            return
        # Review 526419e V3: another device of this account re-keyed the same
        # folders first; resent unchanged, this batch was refused for good.
        if superseded_rekey(self):
            abandon_pending_rekey(self)
            return
        pending = pending_states.rekey_batch(self._db)
        dek_map = pending.get("dek_map")
        if not dek_map and self._dek_mgr is not None and not pending.get("identity_rotation"):
            # R17-N8, capability finding 689: a batch with no new key (a level
            # change: an envelope and its access.set) has nothing to re-seal.
            # The pull just made may have changed it (a removal took its
            # access); it goes out again as it is now.
            return
        if not dek_map or self._dek_mgr is None:
            raise RuntimeError(
                "Atomic re-key batch was refused and this device cannot rebase it"
            )
        revoked_user_id = pending["revoked_user_id"]
        object_ids = set(pending["object_ids"])
        # Review 688edcb V1: a row that is not where the re-key left it holds
        # a user's edit. The batch still takes the server copy (re-sealed), the
        # edit is held and comes back as a conflict once the batch landed.
        rekeyed_versions = dict(pending.get("rekeyed_versions") or {})
        held = dict(pending.get("held_edits") or {})
        tombstones = list(pending.get("envelope_tombstones", []))
        tombstoned = {item["id"] for item in tombstones}
        shadows = {
            row["object_id"]: row for row in self._db.fetchall(
                "SELECT object_id, server_version, server_payload, server_parent_ref, "
                "server_is_deleted FROM sync_conflicts"
            )
        }
        settled: set[str] = set()
        visited: set[str] = set()
        refused_copies = self._db.get_meta_json(REFUSED_COPIES_META) or {}

        def onto_refused_copy(table: str, row, kinds: tuple[tuple[str, BlobKind], ...]) -> None:
            """R16-Z SM5 (deep stateful run): the server holds a newer copy of
            a batch object that this device refused (its author may not write
            there by the log here, e.g. the former admin after a handover), so
            no shadow came. Resent as it was, the batch was refused for good.
            The device's own copy stays, one version above the refused one.

            R16-Z SM18 (TeamLogMachine): a tombstone too. The former admin's
            re-key moved a folder deleted here onto its key; refused here, the
            tombstone went out on its old base for good. Its blobs stay sealed
            below the row version (a delete only bumps it), as _rebase_local
            reseals them.

            R16-N2 (nightly TeamLogMachine): the row may hold this device's own
            edit queued before the batch (not a version the batch made). With
            the server copy refused there is no conflict to show it against:
            it went out on its old base for good. It goes above the refused
            copy as well."""
            copy = refused_copies.get(row["id"]) if row["id"] in object_ids else None
            if copy is None:
                return
            server_version, server_hash = copy
            if (server_version, server_hash) == (row["base_version"], row["base_hash"]):
                return
            version = max(server_version + 1, row["version"])
            deleted = bool(row["is_deleted"])
            sealed = []
            for column, kind in kinds:
                blob = bytes(row[column])
                dek_raw = parse_envelope(blob).dek_id
                dek = self._dek_mgr.unlock_dek(bytes_to_ulid(dek_raw))
                sealed.append(encrypt(
                    plaintext=open_sealed(blob, dek, row["id"], row["version"], kind, deleted=deleted)[0],
                    dek=dek, dek_id=dek_raw, object_id=ulid_to_bytes(row["id"]),
                    version=version - 1 if deleted else version, blob_kind=kind,
                ))
            columns = ", ".join(f"{column} = ?" for column, _kind in kinds)
            self._db.execute(
                f"UPDATE {table} SET {columns}, version = ? WHERE id = ?",
                (*sealed, version, row["id"]),
            )
            self._set_base(row["id"], server_version, server_hash)
            rekeyed_versions[row["id"]] = version
            settled.add(row["id"])

        revoked_holders = self._revoked_unpinned_holders(list(dek_map), revoked_user_id)
        revoked_holders |= queued_for_removal(self._db)

        def sealed_with(blob: bytes, dek_id: bytes) -> bool:
            try:
                return parse_envelope(blob).dek_id == dek_id
            except ValueError:
                return False

        batch_old_raw = {ulid_to_bytes(old) for old in dek_map}

        def held_node(row) -> dict:
            # Review e443cbc #438 (7): a folder deleted here is held as its
            # delete, as an entry is; it comes back as a conflict once the
            # batch landed.
            if row["is_deleted"]:
                return {"kind": "node", "deleted": True, "parent": row["parent_id"]}
            return {
                "kind": "node", "version": row["version"], "parent": row["parent_id"],
                "meta": bytes(row["encrypted_meta"]).hex(),
            }

        self._db.begin()
        try:
            for old_dek_id, new_dek_id in dek_map.items():
                old_dek = self._dek_mgr.unlock_dek(old_dek_id)
                new_dek = self._dek_mgr.unlock_dek(new_dek_id)
                old_raw = ulid_to_bytes(old_dek_id)
                folder_ids = {
                    row["id"] for row in self._db.fetchall(
                        "SELECT id FROM nodes WHERE dek_id = ?", (new_dek_id,)
                    )
                }
                if not folder_ids:
                    continue
                marks = ",".join("?" * len(folder_ids))
                # Nightly run on c78fd19: a batch copy the user moved out of the
                # re-keyed folders here, while the server copy is still in them,
                # was never looked at again and sank the batch on every push.
                moved_out = sorted(
                    oid for oid in object_ids
                    if oid in shadows and shadows[oid]["server_parent_ref"] in folder_ids
                )
                out_marks = ",".join("?" * len(moved_out))

                def reseal(blob: bytes, object_id: str, version: int, kind: BlobKind) -> bytes:
                    plain = decrypt(
                        blob, old_dek, ulid_to_bytes(object_id), version,
                        expected_blob_kind=kind,
                    )
                    return encrypt(
                        plaintext=plain, dek=new_dek, dek_id=ulid_to_bytes(new_dek_id),
                        object_id=ulid_to_bytes(object_id), version=version + 1,
                        blob_kind=kind,
                    )

                for row in self._db.fetchall(
                    "SELECT id, parent_id, encrypted_meta, version, is_deleted, base_version, base_hash, "
                    f"{outbox.queued('nodes')} AS queued FROM nodes "
                    f"WHERE (id IN ({marks}) OR parent_id IN ({marks}) "
                    f"OR (id IN ({out_marks}) AND {outbox.queued('nodes')})) "
                    # Seed 858585: a folder deleted here whose delete lost to a
                    # restore was never rebased and sank the batch on every push.
                    f"AND (is_deleted = 0 OR {outbox.queued('nodes')})",
                    tuple(folder_ids) * 2 + tuple(moved_out),
                ):
                    node_id = row["id"]
                    visited.add(node_id)
                    if row["queued"]:
                        shadow = shadows.get(node_id) if node_id in object_ids else None
                        if shadow is None:
                            onto_refused_copy("nodes", row, (("encrypted_meta", BlobKind.NODE_META),))
                            continue
                        blob = bytes(shadow["server_payload"])
                        version = shadow["server_version"]
                        parent_id = shadow["server_parent_ref"]
                        if not shadow["server_is_deleted"] and not sealed_with(blob, old_raw) and any(
                            sealed_with(blob, raw) for raw in batch_old_raw
                        ):
                            # A re-keyed subfolder's meta is sealed with its
                            # re-keyed parent's key: the parent's pass re-seals
                            # it. Put back as the server has it, the copy went
                            # out at the server's version and sank the batch on
                            # every push (stateful test, second admin).
                            continue
                        if shadow["server_is_deleted"] or not sealed_with(blob, old_raw):
                            governed = parent_id in folder_ids or (
                                not parent_id and node_id in folder_ids
                            )
                            if not shadow["server_is_deleted"] and governed:
                                raise RuntimeError(
                                    f"Folder {node_id} was sealed with another key "
                                    "during the re-key"
                                )
                            own_edit = rekeyed_versions.get(node_id) != row["version"]
                            if row["is_deleted"] and shadow["server_is_deleted"]:
                                own_edit = False  # deleted on both sides: nothing to hold
                            if own_edit and node_id not in folder_ids:
                                # Stateful test SM41: as SM37 for entries - the
                                # user's edit leaves the batch and stays a conflict.
                                object_ids.discard(node_id)
                                continue
                            if own_edit:
                                # SM41: the re-keyed folder itself rides in the
                                # batch as the server has it; the edit is held
                                # and comes back as a conflict with that copy.
                                held[node_id] = {
                                    **held_node(row),
                                    "server_deleted": bool(shadow["server_is_deleted"]),
                                }
                            outbox.drop_write(self._db, node_id)
                            self._db.execute(
                                "UPDATE nodes SET version = 0 WHERE id = ?", (node_id,)
                            )
                            self._apply_node(
                                node_id, parent_id, blob, version, shadow["server_is_deleted"]
                            )
                            settled.add(node_id)
                            if node_id in folder_ids:
                                # Still the new DEK's folder: its DEK and
                                # envelopes ride on it, the copy goes back as is.
                                outbox.queue_write(self._db, node_id)
                            else:
                                object_ids.discard(node_id)
                            continue
                        # A row edited again after an earlier rebase held it:
                        # the newer edit is held (review e4cd15a S1).
                        if rekeyed_versions.get(node_id) != row["version"]:
                            held[node_id] = held_node(row)
                    else:
                        blob = bytes(row["encrypted_meta"])
                        version = row["version"]
                        parent_id = row["parent_id"]
                        if not sealed_with(blob, old_raw):
                            continue
                    outbox.queue_write(self._db, node_id)
                    self._db.execute(
                        "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, version = ?, "
                        "is_deleted = 0 WHERE id = ?",
                        (
                            parent_id, reseal(blob, node_id, version, BlobKind.NODE_META),
                            version + 1, node_id,
                        ),
                    )
                    self._set_base(node_id, version, row_payload_hash(blob, None))
                    rekeyed_versions[node_id] = version + 1
                    object_ids.add(node_id)
                    settled.add(node_id)

                for row in self._db.fetchall(
                    "SELECT id, node_id, encrypted_meta, encrypted_data, dek_id, version, base_version, "
                    f"base_hash, {outbox.queued('entries')} AS queued, is_deleted FROM entries "
                    f"WHERE (node_id IN ({marks}) "
                    f"OR (id IN ({out_marks}) AND {outbox.queued('entries')})) "
                    f"AND (is_deleted = 0 OR {outbox.queued('entries')})",
                    tuple(folder_ids) + tuple(moved_out),
                ):
                    entry_id = row["id"]
                    visited.add(entry_id)
                    if row["queued"]:
                        shadow = shadows.get(entry_id) if entry_id in object_ids else None
                        if shadow is None:
                            onto_refused_copy("entries", row, (
                                ("encrypted_meta", BlobKind.ENTRY_META), ("encrypted_data", BlobKind.ENTRY_DATA),
                            ))
                            continue
                        payload = bytes(shadow["server_payload"])
                        version = shadow["server_version"]
                        node_id = shadow["server_parent_ref"]
                        meta_len = (
                            struct.unpack(">I", payload[:4])[0] if len(payload) >= 4 else 0
                        )
                        meta = payload[4:4 + meta_len]
                        data = payload[4 + meta_len:]
                        if shadow["server_is_deleted"] or not sealed_with(meta, old_raw):
                            if not shadow["server_is_deleted"] and node_id in folder_ids:
                                raise RuntimeError(
                                    f"Entry {entry_id} was sealed with another key "
                                    "during the re-key"
                                )
                            if rekeyed_versions.get(entry_id) != row["version"]:
                                # Stateful test SM37: the row holds a user's edit
                                # (made before the re-key or after it). Taken over,
                                # that edit was lost without a conflict; it leaves
                                # the batch and stays a conflict with the server copy.
                                object_ids.discard(entry_id)
                                continue
                            outbox.drop_write(self._db, entry_id)
                            self._db.execute(
                                "UPDATE entries SET version = 0 WHERE id = ?", (entry_id,)
                            )
                            self._apply_entry(
                                entry_id, node_id, payload, version,
                                shadow["server_is_deleted"],
                            )
                            object_ids.discard(entry_id)
                            settled.add(entry_id)
                            continue
                        if rekeyed_versions.get(entry_id) != row["version"]:
                            # Edited again after an earlier rebase held it
                            # (review e4cd15a S1): the newer edit is held, the
                            # earlier one goes to the entry's history.
                            if entry_id in held:
                                self._archive_held_edit(entry_id, held[entry_id])
                            # A local delete is held like an edit: it comes
                            # back as a conflict with the server copy.
                            held[entry_id] = {
                                "kind": "entry", "deleted": True, "parent": row["node_id"],
                            } if row["is_deleted"] else {
                                "kind": "entry", "version": row["version"],
                                "parent": row["node_id"],
                                "meta": bytes(row["encrypted_meta"]).hex(),
                                "data": bytes(row["encrypted_data"]).hex(),
                            }
                    elif row["is_deleted"]:
                        continue
                    else:
                        if row["dek_id"] not in (None, old_dek_id):
                            continue
                        meta = bytes(row["encrypted_meta"])
                        data = bytes(row["encrypted_data"])
                        version = row["version"]
                        node_id = row["node_id"]
                        if not sealed_with(meta, old_raw):
                            continue
                    outbox.queue_write(self._db, entry_id)
                    self._db.execute(
                        "UPDATE entries SET node_id = ?, encrypted_meta = ?, "
                        "encrypted_data = ?, dek_id = ?, version = ?, is_deleted = 0 "
                        "WHERE id = ?",
                        (
                            node_id,
                            reseal(meta, entry_id, version, BlobKind.ENTRY_META),
                            reseal(data, entry_id, version, BlobKind.ENTRY_DATA),
                            None if node_id in folder_ids else new_dek_id,
                            version + 1, entry_id,
                        ),
                    )
                    self._set_base(entry_id, version, row_payload_hash(meta, data))
                    rekeyed_versions[entry_id] = version + 1
                    object_ids.add(entry_id)
                    settled.add(entry_id)

                # Envelopes another device granted on a revoked DEK meanwhile.
                for env in self._db.fetchall(
                    "SELECT id, user_id, created_by, access_level, encrypted_dek "
                    "FROM access_envelopes WHERE dek_id = ?",
                    (old_dek_id,),
                ):
                    if env["id"] not in tombstoned:
                        tombstones.append({
                            "id": env["id"],
                            "dek_id": old_dek_id,
                            "user_id": env["user_id"],
                            "created_by": env["created_by"],
                            "access_level": env["access_level"],
                            "encrypted_dek": bytes(env["encrypted_dek"]).hex(),
                            "unsent": outbox.is_pending(self._db, outbox.ENVELOPE, env["id"]),
                        })
                        tombstoned.add(env["id"])
                        object_ids.add(env["id"])
                    self._db.execute(
                        "DELETE FROM access_envelopes WHERE id = ?", (env["id"],)
                    )
                    if env["user_id"] in revoked_holders or self._db.fetchone(
                        "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                        (new_dek_id, env["user_id"]),
                    ):
                        continue
                    key_row = reseal_key_row(
                        self._db, env["user_id"], env["created_by"], self._user_id
                    )
                    if key_row is None:
                        if env["created_by"] != self._user_id:
                            continue  # review 7c10379 H2: not a grant this account trusts
                        raise RuntimeError(
                            f"Missing verified encryption key for user {env['user_id']}"
                        )
                    from nacl.public import Box, PublicKey

                    box = Box(
                        self._keypair.to_nacl_private_key(),
                        PublicKey(bytes(key_row["encryption_pk"])),
                    )
                    new_env_id = new_ulid()
                    self._db.execute(
                        "INSERT INTO access_envelopes "
                        "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            new_env_id, new_dek_id, env["user_id"], self._user_id,
                            vouched_access_level(self._db, env["id"], env["access_level"]),
                            bytes(box.encrypt(bytes(new_dek))),
                        ),
                    )
                    object_ids.add(new_env_id)

            # Seed 828282 (#438): a batch copy moved out of the re-keyed folders
            # here, and out of them on the server too, was looked at by neither
            # pass; resent at its old base it sank the batch on every push. As
            # an edit outside the folders (SM37) it leaves the batch and stays
            # a conflict with the server copy.
            object_ids -= {
                oid for oid in shadows
                if oid in object_ids and oid not in visited and (
                    self._db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (oid,))
                    or self._db.fetchone("SELECT 1 FROM entries WHERE id = ?", (oid,))
                )
            }
            if settled:
                marks = ",".join("?" * len(settled))
                self._db.execute(
                    f"DELETE FROM sync_conflicts WHERE object_id IN ({marks})",
                    tuple(settled),
                )
            self._resolve_entry_deks()
            pending_states.set_rekey_batch(self._db, {
                **pending,
                "object_ids": sorted(object_ids),
                "envelope_tombstones": tombstones,
                "rekeyed_versions": rekeyed_versions,
                "held_edits": held,
            })
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise
        for obj_id in settled | tombstoned:
            self._push_cache.pop(obj_id, None)

    def _withdraw_batch_envelopes_of_removed(self, state) -> None:
        """A removed member's unsent envelope leaves the pending batch.

        R17-N8 (state machine seed 20261127): the admin raised a member to
        write (the new envelope and its access.set wait in an atomic batch,
        the old envelope withdrawn in it) and removed the member before the
        batch landed. The removal takes the queued access (resolve_change);
        the new envelope went on in the batch, so the server refused the batch
        on every push and the member's folders were never re-keyed. It is
        dropped (never sent); the old envelope's withdrawal still goes.
        """
        self._withdraw_batch_envelopes_to(queued_for_removal(self._db) | {
            user_id for user_id, member in (state.members.items() if state is not None else ())
            if not member.active
        })

    def _withdraw_batch_envelopes_to(self, removed: set) -> None:
        """The pending batch's unsent envelopes to ``removed`` leave it (never sent)."""
        pending = pending_states.rekey_batch(self._db)
        object_ids = list(pending.get("object_ids") or [])
        if not object_ids or not removed or pending.get("identity_rotation"):
            return  # a rotation's envelopes are judged by its own rules (key vouchers)
        withdrawn = {t["id"] for t in pending.get("envelope_tombstones") or []}
        with self._db.transaction(immediate=True):
            dropped = [
                row["id"] for row in self._db.fetchall(
                    f"SELECT id, user_id FROM access_envelopes WHERE created_by = ? "
                    f"AND id IN ({','.join('?' * len(object_ids))})",
                    (self._user_id, *object_ids),
                )
                if row["user_id"] in removed and row["id"] not in withdrawn
            ]
            if not dropped:
                return
            for envelope_id in dropped:
                logger.warning("The removed member's unsent envelope %s leaves the re-key batch", envelope_id)
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
                outbox.sent(self._db, outbox.ENVELOPE, envelope_id)
                self._push_cache.pop(envelope_id, None)
            pending_states.set_rekey_batch(
                self._db, {**pending, "object_ids": [i for i in object_ids if i not in dropped]})

    def _reseal_team_rekey(self, state) -> bool:
        """Seal a pending re-key's new team keys to the recipients of ``state``.

        Review 1141a20 (envelopes go stale when the head moves): the batch's
        envelopes name the log's recipients when it was made. Another device
        of the admin that changed a folder's access since then left the new
        key with a member the log no longer gives it to (the server refused
        the whole batch on every push), or without one it now does. True when
        an envelope changed (the push collects the batch again).
        """
        from nacl.public import Box, PublicKey

        from .. import teamlog

        pending = pending_states.rekey_batch(self._db)
        dek_map = pending.get("dek_map") or {}
        if not dek_map or state is None or self._dek_mgr is None or self._keypair is None:
            return False
        withheld = queued_for_removal(self._db) | {pending.get("revoked_user_id")}
        object_ids = set(pending.get("object_ids") or [])
        own_sk = self._keypair.to_nacl_private_key()
        changed = False
        self._db.begin()
        try:
            for old_dek_id, new_dek_id in sorted(dek_map.items()):
                found = state.dek_index.get(old_dek_id)
                if found is None or new_dek_id in state.dek_index:
                    continue  # not a team folder, or this re-key is in the log already
                want = {
                    uid: (encryption_pk, level)
                    for uid, encryption_pk, level in teamlog.key_recipients(state, found[0])
                    if uid not in withheld  # this account too (crud._rekey_rows, R16-Z)
                }
                have: set[str] = set()
                for row in self._db.fetchall(
                    "SELECT id, user_id, access_level, encrypted_dek FROM access_envelopes "
                    "WHERE dek_id = ? AND created_by = ? ORDER BY id",
                    (new_dek_id, self._user_id),
                ):
                    if outbox.body(self._db, outbox.TEAM_GRANT, row["id"]) is not None:
                        # R17 #500: a grant made under the new key while the
                        # re-key waited is not in the batch; its access.set is
                        # queued with it (_push_team_grants, after the batch).
                        # Taken for a stale batch envelope it was deleted and
                        # the grant, reported done, never reached the member.
                        continue
                    target = want.get(row["user_id"])
                    current = False
                    if target is not None and target[1] == row["access_level"] and row["user_id"] not in have:
                        try:
                            opened = bytearray(Box(own_sk, PublicKey(bytes.fromhex(target[0]))).decrypt(
                                bytes(row["encrypted_dek"])
                            ))
                            opened[:] = bytes(len(opened))
                            current = True
                        except CryptoError:
                            pass
                    if current:
                        have.add(row["user_id"])
                        continue
                    # Never sent (the batch is atomic): it just goes.
                    self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (row["id"],))
                    object_ids.discard(row["id"])
                    self._push_cache.pop(row["id"], None)
                    changed = True
                missing = sorted(set(want) - have)
                if not missing:
                    continue
                new_dek = self._dek_mgr.unlock_dek(new_dek_id)
                for uid in missing:
                    encryption_pk, level = want[uid]
                    envelope_id = new_ulid()
                    self._db.execute(
                        "INSERT INTO access_envelopes "
                        "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (envelope_id, new_dek_id, uid, self._user_id, level,
                         bytes(Box(own_sk, PublicKey(bytes.fromhex(encryption_pk))).encrypt(bytes(new_dek)))),
                    )
                    object_ids.add(envelope_id)
                    changed = True
            if changed:
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": sorted(object_ids)})
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise
        return changed

    def _reseal_under_successors(self) -> dict[str, str]:
        """Seal unsent items again under the key their folder has now.

        Stateful test SM26: the laptop created a folder in a shared folder,
        then pulled the phone's re-key after a member was removed. The unsent
        folder was still sealed with the DEK the member holds and went to the
        server so: the revoked member could read it. Before a push, a live
        unsent item sealed with a retired folder DEK is sealed again with that
        folder's current DEK, as a kept conflict copy is (review 526419e N9).

        Stateful test SM28: pushed before the re-key was pulled, the server
        took such an item as it was. After a pull, this device's own write
        that the server holds under a retired DEK is sealed again one version
        up and sent as a change: by the writer, and by the folder's owner for
        any writer's item (capability review run 134).

        Review 9 E3: an item whose folder has a key this device does not hold
        yet waits, alone: it is returned (id -> why) and left out of the push
        (``_reseal_waits``). Before, its error failed every push and pull.
        """
        self._reseal_waits: dict[str, str] = {}
        if self._dek_mgr is None:
            return self._reseal_waits
        retired = {
            row["id"] for row in self._db.fetchall(
                "SELECT id FROM deks WHERE scope = 'folder' AND node_id IS NULL"
            )
        }
        if not retired:
            self._release_held_own_envelopes()
            return self._reseal_waits

        def retired_dek(blob: bytes) -> Optional[bytes]:
            try:
                dek_id = parse_envelope(blob).dek_id
            except ValueError:
                return None
            return dek_id if bytes_to_ulid(dek_id) in retired else None

        targets: dict = {}

        def successor(blob: bytes, folder_id: str) -> Optional[tuple[str, bytes, bytearray]]:
            dek_id = retired_dek(blob)
            if dek_id is None:
                return None
            old_id = bytes_to_ulid(dek_id)
            self._dek_mgr.unlock_dek(old_id)
            to = targets.get((dek_id, folder_id))
            if to is None:
                return None
            if isinstance(to, Exception):
                raise to
            return old_id, ulid_to_bytes(to[0]), to[1]

        def reseal(blob: bytes, object_id: str, version: int, new_version: int, kind: BlobKind,
                   old_id: str, new_id: bytes, new: bytearray) -> bytes:
            plain = decrypt(
                blob, self._dek_mgr.unlock_dek(old_id), ulid_to_bytes(object_id), version,
                expected_blob_kind=kind,
            )
            return encrypt(
                plaintext=plain, dek=new, dek_id=new_id, object_id=ulid_to_bytes(object_id),
                version=new_version, blob_kind=kind,
            )

        mine = _MINE + " AS mine"
        # Capability review run 134: the writer's own record of its write can
        # be lost (a web tab signed in again after a password change elsewhere,
        # a new tab, a device never used again), and then nothing resealed it.
        # The folder's owner, whose KEK holds the folder's current key, finishes
        # the re-key for every live item, whoever wrote it, as the re-key does.
        foreign = set(self._db.get_meta_json("foreign_dek_ids") or [])

        replaced: dict[str, bool] = {}

        def due(row, blob: bytes, folder_id: str) -> Optional[tuple[str, bytes, bytearray]]:
            if not row["mine"]:
                # R15 #441 rule (crud rekey_folder), here too: another
                # writer's item below a deleted folder is not sealed again as
                # a live one. R16-Z SM4 let a new admin open that key again,
                # and its re-seal revived the folder, whose name is sealed with
                # a parent key it never holds. The caller trashes it instead
                # when this device sent the folder's delete (its own intent
                # took the folder's contents); otherwise it keeps the old key.
                if row["folder_deleted"] and not trashed(row):
                    return None
                try:
                    found = successor(blob, folder_id)
                except (CryptoError, KeyError, ValueError):
                    return None  # another account's key this device does not open
                if found is None or bytes_to_ulid(found[1]) in foreign:
                    return None
                # Only a key a re-key replaced (its archive opens to it): an
                # unlabelled tier-2 DEK also looks unbound here.
                if found[0] not in replaced:
                    replaced[found[0]] = self._dek_mgr.successor_of(found[0]) is not None
                return found if replaced[found[0]] else None
            try:
                return successor(blob, folder_id)
            except (CryptoError, KeyError, ValueError):
                # Review c78fd19 (R13-8): a new admin's handover re-key moves a
                # folder whose name the former admin sealed with the root key
                # of theirs (unbound here). Nothing of this device's is under it.
                return None

        def waits_or_due(row, blob: bytes, folder_id: str) -> Optional[tuple[str, bytes, bytearray]]:
            try:
                return due(row, blob, folder_id)
            except FolderKeyNotHeld as exc:
                self._reseal_waits[row["id"]] = str(exc)
                return None

        def trashed(row) -> int:
            # Stateful test SecondAdminMachine@41: another device's item landed
            # in a folder before a device that never saw it deleted the folder;
            # it stayed live below the tombstone on the removed member's key
            # (nothing live may stay there: review d150605 #1). It goes to the
            # trash with its folder, on the folder's current key; a restore of
            # the folder brings it back.
            return int(not row["mine"] and bool(row["folder_deleted_here"]))

        # The folder's delete the server holds is this device's (SM28 'mine').
        deleted_here = (
            "EXISTS (SELECT 1 FROM nodes p JOIN object_sent_version s ON s.object_id = p.id "
            "AND s.version = p.version WHERE p.id = {parent} AND p.is_deleted = 1) AS folder_deleted_here"
        )
        resealed: list[str] = []
        self._db.begin()
        try:
            # One read of the log for every key this unlocks (review 8bc70f7 M8).
            with log_read_once(self._db):
                nodes = self._db.fetchall(
                    f"SELECT id, parent_id, encrypted_meta, version, {outbox.queued('nodes')} AS queued, "
                    "EXISTS (SELECT 1 FROM nodes p WHERE p.id = nodes.parent_id AND p.is_deleted = 1) "
                    "AS folder_deleted, " + deleted_here.format(parent="nodes.parent_id") + ", "
                    + mine.format(t="nodes") + " FROM nodes WHERE is_deleted = 0"
                )
                entries = self._db.fetchall(
                    "SELECT id, node_id, dek_id, encrypted_meta, encrypted_data, version, "
                    f"{outbox.queued('entries')} AS queued, "
                    "EXISTS (SELECT 1 FROM nodes p WHERE p.id = entries.node_id AND p.is_deleted = 1) "
                    "AS folder_deleted, " + deleted_here.format(parent="entries.node_id") + ", "
                    + mine.format(t="entries") + " FROM entries WHERE is_deleted = 0"
                )
                sealed = [(bytes(r["encrypted_meta"]), r["parent_id"] or r["id"]) for r in nodes]
                sealed += [(bytes(r["encrypted_meta"]), r["node_id"]) for r in entries]
                targets.update(self._successor_targets([
                    (dek_id, folder_id) for blob, folder_id in sealed
                    if (dek_id := retired_dek(blob)) is not None
                ]))
                for row in nodes:
                    blob = bytes(row["encrypted_meta"])
                    # A folder's name is sealed with its parent's key (a root's with its own).
                    found = waits_or_due(row, blob, row["parent_id"] or row["id"])
                    if found is None:
                        continue
                    old_id, new_id, new = found
                    version = row["version"] + (0 if row["queued"] else 1)
                    trash = trashed(row)
                    outbox.queue_write(self._db, row["id"])
                    self._db.execute(
                        "UPDATE nodes SET encrypted_meta = ?, version = ?, is_deleted = ? WHERE id = ?",
                        (reseal(blob, row["id"], row["version"], version - trash, BlobKind.NODE_META,
                                old_id, new_id, new),
                         version, trash, row["id"]),
                    )
                    resealed.append(row["id"])
                for row in entries:
                    meta = bytes(row["encrypted_meta"])
                    found = waits_or_due(row, meta, row["node_id"])
                    if found is None:
                        continue
                    old_id, new_id, new = found
                    version = row["version"] + (0 if row["queued"] else 1)
                    trash = trashed(row)
                    outbox.queue_write(self._db, row["id"])
                    self._db.execute(
                        "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, dek_id = ?, "
                        "version = ?, is_deleted = ? WHERE id = ?",
                        (
                            reseal(meta, row["id"], row["version"], version - trash, BlobKind.ENTRY_META,
                                   old_id, new_id, new),
                            reseal(bytes(row["encrypted_data"]), row["id"], row["version"], version - trash,
                                   BlobKind.ENTRY_DATA, old_id, new_id, new),
                            bytes_to_ulid(new_id) if row["dek_id"] == old_id else row["dek_id"],
                            version, trash, row["id"],
                        ),
                    )
                    resealed.append(row["id"])
                if resealed:
                    # Stateful test SM33: a resealed own write in a folder deleted
                    # elsewhere was refused ('parent folder is deleted') on every
                    # push; the pull had revived such folders before this ran.
                    self._revive_folders_of_unsent()
                self._db.commit()
        except Exception:
            self._db.rollback()
            raise
        for object_id in resealed:
            self._push_cache.pop(object_id, None)
        self._release_held_own_envelopes()
        return self._reseal_waits

    def _own_items_sealed_with(self, dek_id: str) -> bool:
        """An item of this device's own (unsent, or its write the server
        holds; a deletion too: it stays in the trash) is sealed with ``dek_id``."""
        return dek_id in self._own_item_keys()

    def _own_item_keys(self, held: bool = False) -> set[str]:
        """The keys this device's own items (as ``_own_items_sealed_with``) are
        sealed with; ``held``: the trash here too, whoever wrote it.

        Not another writer's live item: its writer, or the re-key, seals it
        again (R15 test_the_new_admin_rekeys_past_a_deleted_folder: a carried
        key for such an item below a deleted folder re-sent it as a stale
        write, a conflict for good)."""
        keys = set()
        for table in ("nodes", "entries"):
            mine = _MINE.format(t=table)
            for row in self._db.fetchall(
                f"SELECT encrypted_meta FROM {table} WHERE "
                + (f"({mine}) OR {table}.is_deleted = 1" if held else mine)
            ):
                try:
                    keys.add(bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id))
                except ValueError:
                    continue
        return keys

    def rotation_carried_keys(self) -> dict[str, tuple[bytearray, str]]:
        """Keys this device holds only by an envelope to its current identity
        and its own items are sealed with: ``dek_id -> (key copy, level)``.

        Stateful seed (second admin, p503_sa3 failure 1): B rotated the
        account's identity; C, stale, renamed a folder and edited an entry
        under a key a former admin had sealed to the old identity. The
        handback re-key replaced that key and B's rotation reissued only
        current keys, so after C took the rotation over nothing here opened
        the old key again: its unsent edits could never be sealed on the new
        one. Read before the takeover gives the old identity up; the takeover
        seals each to the new identity, kept here (OWN_LOCAL_ENVELOPES_META)
        and released as held own envelopes are."""
        carried: dict[str, tuple[bytearray, str]] = {}
        if self._dek_mgr is None:
            return carried
        with log_read_once(self._db):
            for dek_id in sorted(self._own_item_keys()):
                row = self._db.fetchone(
                    "SELECT access_level FROM access_envelopes WHERE dek_id = ? AND user_id = ? "
                    "ORDER BY access_level = 'write' DESC LIMIT 1", (dek_id, self._user_id))
                if row is None:
                    continue
                try:
                    raw = self._dek_mgr.unlock_dek(dek_id)
                except (CryptoError, RuntimeError, KeyError, ValueError):
                    continue
                if self._dek_mgr.opened_by_envelope(dek_id):
                    carried[dek_id] = (bytearray(raw), row["access_level"])
        return carried

    def carry_held_keys(self, envelopes: list[dict]) -> None:
        """Seal to this account, kept here (OWN_LOCAL_ENVELOPES_META, never
        sent), the key of each of ``envelopes`` - this account's, from another
        member, about to be withdrawn or to lose its sender's authority - that
        an item here, the trash too, is sealed with.

        Stateful seed (second admin, p509 sa2): a former admin's re-key had
        given the account a folder key only by envelope. B's re-key of the
        folder before removing that admin withdrew the envelope and left the
        trash there on the old key; the removal then took the sender's
        authority from every copy. B's trash and A's unsent restore of the
        folder never opened again. A key opens through this copy only as the
        log lets an admin open it (envelope_valid, superseded_envelope_valid:
        the folder's current key held), and goes as the takeover's do
        (_release_held_own_envelopes)."""
        if self._dek_mgr is None or self._keypair is None:
            return
        wanted = sorted({
            env["dek_id"] for env in envelopes
            if env.get("user_id") == self._user_id and env.get("created_by") not in (None, self._user_id)
        })
        if not wanted:
            return
        carried = self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
        have = {item["dek_id"] for item in carried if item.get("created_by") == self._user_id}
        held = self._own_item_keys(held=True)
        from ..crypto.envelope_crypto import create_envelope

        added = []
        for dek_id in wanted:
            if dek_id in have or dek_id not in held:
                continue
            try:
                raw = self._dek_mgr.unlock_dek(dek_id)
            except (CryptoError, RuntimeError, KeyError, ValueError):
                continue
            if not self._dek_mgr.opened_by_envelope(dek_id):
                continue  # the account's own key: its KEK opens it
            level = next((env.get("access_level") for env in envelopes if env.get("dek_id") == dek_id), "write")
            added.append({
                "id": new_ulid(), "dek_id": dek_id, "user_id": self._user_id,
                "created_by": self._user_id, "access_level": level or "write",
                "encrypted_dek": create_envelope(
                    raw, self._keypair.to_nacl_private_key().encode(), bytes(self._keypair.encryption_pk)).hex(),
            })
        if added:
            self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, carried + added)

    def carry_keys_of_removed(self, removed: set[str]) -> None:
        """``carry_held_keys`` for this account's envelopes from ``removed``,
        before a log that removes them is stored."""
        if not removed:
            return
        marks = ",".join("?" * len(removed))
        self.carry_held_keys([dict(row) for row in self._db.fetchall(
            "SELECT dek_id, user_id, created_by, access_level FROM access_envelopes "
            f"WHERE user_id = ? AND created_by IN ({marks})", (self._user_id, *sorted(removed)))])

    def hold_own_envelope(self, envelope_id: str) -> bool:
        """Keep this account's envelope a pulled tombstone withdraws while own
        items here are still sealed with its key (True: kept).

        Stateful seed (second admin, review 10): a former admin's re-key gave
        this account the folder's key only by envelope; the admin's next
        re-key withdrew it on the server. Applied at once, the tombstone took
        the key from a device whose own unsent entry was still sealed with it,
        and that entry could never be sealed again on the new key (lost).
        Test unpulled_device_re_keys_what_another_re_keyed: the same for B's
        unsent delete of the folder, whose trashed copy no longer opened. The
        envelope opens only as the log allows (may_open_superseded) and goes
        once those items are sealed again or can no longer be.

        Stateful seed (second admin, p503_sa3): this device's own handover
        re-key had withdrawn the envelope here (still this account's authority
        until the batch lands, as the key manager reads it) when another
        device's rival re-key withdrew it on the server. Not held, the dropped
        batch had no envelope to put back, and the trashed entries it had left
        on the old key never opened again."""
        dek_id = self._own_envelope_dek(envelope_id)
        if dek_id is None or not self._own_items_sealed_with(dek_id):
            return False
        held = self._db.get_meta_json(HELD_OWN_ENVELOPES_META) or []
        if envelope_id not in held:
            self._db.set_meta_json(HELD_OWN_ENVELOPES_META, held + [envelope_id])
        return True

    def _own_envelope_dek(self, envelope_id: str) -> Optional[str]:
        """The key of this account's envelope held here or withdrawn here
        only by this device's own pending re-key batch."""
        row = self._db.fetchone(
            "SELECT dek_id FROM access_envelopes WHERE id = ? AND user_id = ?", (envelope_id, self._user_id)
        )
        if row is not None:
            return row["dek_id"]
        return next((
            item["dek_id"] for item in pending_states.rekey_batch(self._db).get("envelope_tombstones") or []
            if item["id"] == envelope_id and item.get("user_id") == self._user_id
        ), None)

    def _release_held_own_envelopes(self) -> None:
        carried = self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
        if carried:
            from .. import teamlog

            keys = self._own_item_keys(held=True)  # carry_held_keys: the trash too
            # A key held back from the rotation batch (rotation_holds_back_stale)
            # stays while it is its folder's current one: the queued re-key
            # opens it to seal what is under it again.
            team = local_team_state(self._db)
            current = {teamlog.current_key(team, folder) for folder in team.folders} if team else set()
            keep_carried = [item for item in carried if item["dek_id"] in keys or item["dek_id"] in current]
            if keep_carried != carried:
                self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, keep_carried)
        held = self._db.get_meta_json(HELD_OWN_ENVELOPES_META) or []
        if not held or self._dek_mgr is None:
            return
        keep = []
        with self._db.transaction():
            for envelope_id in held:
                dek_id = self._own_envelope_dek(envelope_id)
                if dek_id is None:
                    continue
                if self._own_items_sealed_with(dek_id):
                    try:
                        self._dek_mgr.unlock_dek(dek_id)
                        keep.append(envelope_id)
                        continue
                    except (CryptoError, RuntimeError, KeyError, ValueError):
                        pass  # nothing here can seal them again: the tombstone stands
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
                self._db.execute(
                    "INSERT OR IGNORE INTO withdrawn_envelopes (envelope_id) VALUES (?)", (envelope_id,)
                )
            self._db.set_meta_json(HELD_OWN_ENVELOPES_META, keep)

    def _rotation_envelopes_on_successors(self) -> None:
        """R16-Z SM20 (deep stateful run): an unsent identity rotation re-sealed
        a grant under a folder key another device's re-key has since replaced
        (pulled after the rotation was built). The server takes no live
        envelope under a key that names no folder any more ('envelope
        references unknown DEK') and refused the whole rotation on every push.
        As for a grant outside the rotation (SM19c, _grant_again_on_successors):
        the retired copy leaves the unit; a member the re-key neither withdrew
        nor gave the current key gets it on that key, in the unit."""
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or self._dek_mgr is None or self._keypair is None:
            return
        from ulid import ULID

        from ..crypto.envelope_crypto import create_envelope

        tombstoned = {item["id"] for item in pending.get("envelope_tombstones") or []}
        resealed = [i for i in pending.get("object_ids") or [] if i not in tombstoned]
        if not resealed:
            return
        rows = self._db.fetchall(
            "SELECT e.id, e.dek_id, e.user_id, e.access_level FROM access_envelopes e "
            "JOIN deks d ON d.id = e.dek_id WHERE d.scope = 'folder' AND d.node_id IS NULL "
            f"AND e.id IN ({','.join('?' * len(resealed))})",
            tuple(resealed),
        )
        object_ids = list(pending["object_ids"])
        withheld = queued_for_removal(self._db)
        own_sk = self._keypair.to_nacl_private_key().encode()
        changed = False
        with self._db.transaction():
            for env in rows:
                current, withdrawn = current_folder_key(
                    self._db, self._dek_mgr, env["dek_id"], env["user_id"], ULID.from_str(env["id"]).milliseconds
                )
                if current is None:
                    continue
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (env["id"],))
                object_ids.remove(env["id"])
                self._push_cache.pop(env["id"], None)
                changed = True
                key_row = self._db.fetchone(
                    "SELECT encryption_pk FROM known_keys WHERE user_id = ?", (env["user_id"],)
                )
                if withdrawn or key_row is None or env["user_id"] in withheld or self._db.fetchone(
                    "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                    (current, env["user_id"]),
                ):
                    continue
                new_id = new_ulid()
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_id, current, env["user_id"], self._user_id, env["access_level"],
                     create_envelope(self._dek_mgr.unlock_dek(current), own_sk, bytes(key_row["encryption_pk"]))),
                )
                object_ids.append(new_id)
                # Envelopes are pushed with their folder.
                outbox.queue_writes(self._db, "nodes", "id = (SELECT node_id FROM deks WHERE id = ?)", (current,))
            if changed:
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": object_ids})

    def _rotation_seals_pulled_foreign_keys(self) -> None:
        """R15 #441 for a key pulled after the unsent identity rotation was built.

        Review 10 follow-up (scripted pending_rotation_meets_a_logged_member_remove,
        second admin): the second admin re-keyed a folder during a handover
        and handed the role back while B's rotation waited. The new key came
        only as the second admin's envelope, sealed to the account's old key;
        the rotation, built before, sealed only the keys held then. Once it
        landed no device of the account opened the folder, and nobody else
        may reissue an admin's key. The admin seals it to itself in the batch.
        """
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or self._dek_mgr is None or self._keypair is None:
            return
        from .. import teamlog
        from ..crypto.envelope_crypto import create_envelope

        team = local_team_state(self._db)
        if team is None or not teamlog.is_admin(team, self._user_id):
            return
        foreign = set(self._db.get_meta_json("foreign_dek_ids") or [])
        object_ids = list(pending.get("object_ids") or [])
        in_batch = set(object_ids)
        own_sk = self._keypair.to_nacl_private_key().encode()
        own_pk = bytes(self._keypair.encryption_pk)
        added = []
        with self._db.transaction():
            for folder in sorted(team.folders):
                dek_id = teamlog.current_key(team, folder)
                if dek_id not in foreign or not teamlog.may_seal(team, folder) or any(
                    row["id"] in in_batch for row in self._db.fetchall(
                        "SELECT id FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                        (dek_id, self._user_id),
                    )
                ) or not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):
                    continue
                try:
                    dek = self._dek_mgr.unlock_dek(dek_id)
                except (CryptoError, RuntimeError, KeyError, ValueError):
                    continue  # not held here: nothing to seal
                new_id = new_ulid()
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_id, dek_id, self._user_id, self._user_id,
                     team.access.get(folder, {}).get(self._user_id, "write"),
                     create_envelope(dek, own_sk, own_pk)),
                )
                added.append(new_id)
                outbox.queue_write(self._db, folder)
            if added:
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": object_ids + added})

    def rotation_holds_back_stale(self, team) -> None:
        """Keep this account's own reissue for a folder waiting for a re-key here.

        Seed test_a_full_resync_does_not_reseal_a_member_queued_for_removal:
        A's unsent identity rotation sealed the folder's key (the second
        admin's re-key, held by its envelope) to A's new identity; then A
        revoked the second admin, whose re-key waits for the rotation to land.
        The server takes no new envelope for a folder waiting for a re-key
        ('folder waits for a re-key'), so every push of the rotation was
        refused for good. This account's envelope stays here
        (OWN_LOCAL_ENVELOPES_META, never sent): once the rotation lands it
        opens the key for that re-key, and it goes as the takeover's do.
        Another member's reissue there is dropped: that re-key seals the new
        key to the log's recipients."""
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or team is None:
            return
        from .. import teamlog

        object_ids = list(pending.get("object_ids") or [])
        kept: dict[str, dict] = {}
        with self._db.transaction():
            for row in self._db.fetchall(
                "SELECT * FROM access_envelopes WHERE created_by = ?", (self._user_id,)
            ):
                found = team.dek_index.get(row["dek_id"])
                if row["id"] not in object_ids or found is None or teamlog.may_seal(team, found[0]):
                    continue
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (row["id"],))
                object_ids.remove(row["id"])
                self._push_cache.pop(row["id"], None)
                if row["user_id"] == self._user_id:
                    kept[row["dek_id"]] = {
                        "id": row["id"], "dek_id": row["dek_id"], "user_id": row["user_id"],
                        "created_by": row["created_by"], "access_level": row["access_level"],
                        "encrypted_dek": bytes(row["encrypted_dek"]).hex(),
                    }
            if object_ids != list(pending.get("object_ids") or []):
                if kept:
                    self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, [
                        item for item in self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
                        if item["dek_id"] not in kept
                    ] + list(kept.values()))
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": object_ids})

    def _grant_again_on_successors(self) -> None:
        """Give a member granted under a key a re-key replaced the folder's current key.

        Stateful test SM62: the phone shared a folder while the laptop's
        re-key of it (another member removed) was built but not yet sent. The
        server took both; the re-key gave envelopes on the new key only to
        the members the laptop knew of, so the phone's member lost the folder
        on every device. This account's envelope under a retired folder key
        whose folder has a current one is sealed again on that key for a
        member not removed on the server.

        Review d615826 H2: only grants this device made itself. A grant it got
        from the server may be a replay of one a re-key withdrew (the server
        also decides who counts as removed), and its own device seals it again.

        Capability review run 139: and only grants made after every re-key
        on the way to the current key was built. A re-key built later may have
        withdrawn the grant on another device (a member removed there), and the
        server can withhold that tombstone and call the member active. The
        successor key's id is signed by its re-key, and a ULID carries the
        time it was made: a grant that is not newer than it was the re-key's
        to keep or drop (SM62's grant came after the re-key was built).

        Capability review run 140: time alone dropped a grant the re-key never
        saw (the phone granted and pushed, then the laptop, not pulled,
        removed someone else). A removal re-key now tags its archive id with
        the member it removed, under the new key (dek.removal_archive_id):
        such a link withholds only that member, whatever the grant's age. The
        time rule stays for archives without the tag.
        """
        if self._dek_mgr is None or self._keypair is None:
            return
        if pending_states.blocker(self._db, pending_states.GRANT_AGAIN):
            return  # the pending re-key decides about these members
        from ulid import ULID

        def current_key(dek_id: str, user_id: str, granted_at: int) -> tuple[Optional[str], bool]:
            return current_folder_key(self._db, self._dek_mgr, dek_id, user_id, granted_at)

        # R16-Z SM19c: a grant never sent under a key a re-key replaced. Once
        # the folder's current key holds the member (or the re-key withdrew
        # them), the retired copy has nothing left to give; the server takes no
        # live envelope under a key that names no folder any more ('envelope
        # references unknown DEK'), so sent it would wait forever.
        def drop_unsent(env_id: str) -> None:
            if outbox.is_pending(self._db, outbox.ENVELOPE, env_id):
                # The outbox row goes with it (schema trigger); its grant's
                # queued log records too (not a trigger: a kept grant moves).
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (env_id,))
                outbox.sent(self._db, outbox.TEAM_GRANT, env_id)

        candidates = []
        settled = []
        for env in self._db.fetchall(
            "SELECT e.id, e.dek_id, e.user_id, e.access_level FROM access_envelopes e "
            "JOIN deks d ON d.id = e.dek_id "
            "WHERE e.created_by = ? AND e.user_id != ? AND d.scope = 'folder' AND d.node_id IS NULL "
            "AND NOT EXISTS (SELECT 1 FROM pulled_envelopes p WHERE p.envelope_id = e.id)",
            (self._user_id, self._user_id),
        ):
            current, withdrawn = current_key(
                env["dek_id"], env["user_id"], ULID.from_str(env["id"]).milliseconds
            )
            if current is None:
                continue
            if withdrawn or self._db.fetchone(
                "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                (current, env["user_id"]),
            ):
                settled.append(env["id"])
                continue
            candidates.append((env, current))
        if settled:
            with self._db.transaction():
                for env_id in settled:
                    drop_unsent(env_id)
        if not candidates:
            return
        try:
            self.pin_envelope_holder_keys()
            revoked = {u.get("id") for u in self.list_users() if u.get("status") == "revoked"}
        except (RuntimeError, OSError) as exc:
            logger.warning("Members granted under a re-keyed folder key not checked: %s", exc)
            return
        from ..crypto.envelope_crypto import create_envelope

        own_sk = self._keypair.to_nacl_private_key().encode()
        withheld = queued_for_removal(self._db)
        with self._db.transaction():
            for env, current in candidates:
                key_row = self._db.fetchone(
                    "SELECT encryption_pk FROM known_keys WHERE user_id = ?", (env["user_id"],)
                )
                if key_row is None:
                    continue
                if env["user_id"] in revoked | withheld or self._db.fetchone(
                    "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                    (current, env["user_id"]),
                ):
                    drop_unsent(env["id"])
                    continue
                new_id = new_ulid()
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        new_id, current, env["user_id"], self._user_id, env["access_level"],
                        create_envelope(
                            self._dek_mgr.unlock_dek(current), own_sk, bytes(key_row["encryption_pk"])
                        ),
                    ),
                )
                grant = outbox.body(self._db, outbox.TEAM_GRANT, env["id"])
                drop_unsent(env["id"])
                if grant is not None:
                    # A grant still waiting with its log records (S6: every
                    # grant) stays one on the new key: its access.set goes in
                    # the new envelope's atomic request. Sent bare, the server
                    # refused it ('team log gives this account no access') and
                    # the member never got the folder. A first folder.key of
                    # the retired key has no place after the re-key's.
                    kept = [change for change in grant if change[0] != "folder.key"]
                    if kept:
                        outbox.put(self._db, outbox.TEAM_GRANT, kept, new_id)
                # Envelopes are pushed with their folder.
                outbox.queue_writes(
                    self._db, "nodes", "id = (SELECT node_id FROM deks WHERE id = ?)", (current,)
                )

    def _seal_to_rotated_members(self) -> None:
        """Seal the current team keys again to a member who rotated its identity.

        Review 1141a20 H1 / goal #369: a member cannot seal team keys, so after
        its member.keys only envelopes on its retired encryption key existed
        and its next unlock opened nothing. An admin device holding a folder's
        current key seals it to the member's new key (the signed record names
        it), once per member.keys record; the marker moves in the same
        transaction as the envelopes, which go out with their folder.
        """
        from ..crypto.envelope_crypto import create_envelope, open_envelope

        if self._dek_mgr is None or self._keypair is None:
            return
        state = self.team_state()
        if state is None:
            return
        done = int(self._db.get_meta(ROTATION_SEALED_META) or -1)
        if done >= state.head_seq:
            return  # no record since: nothing to ask (team_log_trusted opens old keys)
        bodies = [row["body"] for row in self._db.fetchall(
            "SELECT body FROM team_log WHERE seq > ? AND seq <= ? ORDER BY seq",
            (done, state.head_seq),
        )]
        projected = projected_team_state(self._db, self._user_id)
        # docs/CORE_UNIFICATION.md U7e: who gets an envelope, and whether the
        # marker moves, is the core's (core/src/teamlog/rotated.rs).
        plan = sync_core.call(
            "team_log_rotated_seals", state=state.to_core(), done=done, bodies=bodies,
            user_id=self._user_id, trusted=bool(self.team_log_trusted(state)),
            blocked=bool(pending_states.blocker(self._db, pending_states.GRANT_AGAIN)),
            withheld=sorted(queued_for_removal(self._db)),
            projected=None if projected is None else projected.to_core(),
        )
        own_sk = self._keypair.to_nacl_private_key().encode()
        with self._db.transaction():
            for seal in plan["seal"]:
                dek_id, uid, level = seal["dek_id"], seal["user_id"], seal["level"]
                if not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):
                    continue  # another admin holds it
                pk = bytes.fromhex(seal["encryption_pk"])
                sealed = False
                for env in self._db.fetchall(
                    "SELECT encrypted_dek, access_level FROM access_envelopes "
                    "WHERE dek_id = ? AND user_id = ? AND created_by = ?",
                    (dek_id, uid, self._user_id),
                ):
                    try:
                        open_envelope(bytes(env["encrypted_dek"]), own_sk, pk)[:] = bytes(32)
                        sealed = sealed or env["access_level"] == level
                    except CryptoError:
                        pass
                if sealed:
                    continue  # a retry after a crash, or a grant made after the rotation
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_ulid(), dek_id, uid, self._user_id, level,
                     create_envelope(self._dek_mgr.unlock_dek(dek_id), own_sk, pk)),
                )
                outbox.queue_write(self._db, seal["folder"])
            if plan["advance"]:
                self._db.set_meta(ROTATION_SEALED_META, str(state.head_seq))

    def _successor_dek(
        self, dek_id: bytes, dek: bytearray, folder_id: Optional[str]
    ) -> tuple[bytes, bytearray]:
        """The folder's current DEK when ``dek_id`` is a retired folder DEK
        (re-keyed away: scope 'folder', bound to no folder), else the same DEK.

        Review 526419e N9: a held edit, and 'keep local' on any conflict,
        resealed the local copy under the DEK it was written with. After a
        member re-key that is the DEK the removed member holds, so the kept
        copy went to the server readable with the revoked key."""
        to = self._successor_targets([(dek_id, folder_id)]).get((dek_id, folder_id))
        if to is None:
            return dek_id, dek
        if isinstance(to, Exception):
            raise to
        return ulid_to_bytes(to[0]), to[1]

    def _successor_targets(
        self, wanted: list[tuple[bytes, Optional[str]]]
    ) -> dict[tuple[bytes, Optional[str]], Union[tuple[str, bytearray], Exception]]:
        """_successor_dek for many writes: for each (dek_id, folder_id) that
        goes out under another key, that key's id and DEK, or the error its
        write raises (an absent pair goes out as it is).

        Review 8bc70f7 M8: asked once per write, each ask replayed the log and
        sent the core every folder of the team, so one re-key over 40 000 items
        took minutes. The log is read and the core asked once for all.
        """
        asks: dict[tuple[bytes, Optional[str]], Union[tuple[str, str, bytearray], Exception]] = {}
        # Stateful run p518: the folder's key here is the one this device's
        # pending re-key made; its folder.key lands in the same request as
        # the items it already sealed under it. An item sent again (a
        # tombstone GC collected) goes under that key too; asked of the log,
        # which does not name it yet, it waited for ever.
        batch_keys = set((pending_states.rekey_batch(self._db).get("dek_map") or {}).values())
        own: dict = {}
        for dek_id, folder_id in dict.fromkeys(wanted):
            row = self._db.fetchone(
                "SELECT scope, node_id FROM deks WHERE id = ?", (bytes_to_ulid(dek_id),)
            )
            if folder_id is None or row is None or row["scope"] != "folder" or row["node_id"]:
                continue
            try:
                current_id, current = self._dek_mgr.get_dek_for_node(folder_id)
            except KeyError:
                continue
            except Exception as exc:  # raised where this write is sealed, as before
                asks[(dek_id, folder_id)] = exc
                continue
            if current_id is not None and current_id in batch_keys:
                own[(dek_id, folder_id)] = (current_id, current)
            elif current_id is not None:
                asks[(dek_id, folder_id)] = (bytes_to_ulid(dek_id), current_id, current)
        out: dict = {pair: ask for pair, ask in asks.items() if isinstance(ask, Exception)}
        out.update(own)
        # One core call per set of asks whose keys do not chain into each other
        # or name one retired key with two current ones (in practice one call).
        rounds: list[tuple[dict[tuple, tuple[str, str, bytearray]], dict[str, str], set[str]]] = []
        for pair, ask in asks.items():
            if isinstance(ask, Exception):
                continue
            old_id, current_id, _ = ask
            for batch, olds, currents in rounds:
                if olds.get(old_id, current_id) == current_id and old_id not in currents \
                        and current_id not in olds:
                    break
            else:
                batch, olds, currents = {}, {}, set()
                rounds.append((batch, olds, currents))
            batch[pair] = ask
            olds[old_id] = current_id
            currents.add(current_id)
        if not rounds:
            return out
        # The shared core decides (capability review run 365): the folder's
        # current key, and for a team folder only one the log lets us hold.
        team = local_team_state(self._db)
        for batch, olds, currents in rounds:
            pairs = list(batch)
            keys = [batch[p][0] for p in pairs]
            answers = sync_core.call(
                "reseal_targets", team=sync_core.team_input(team, self._user_id, keys),
                successors=olds, held=sorted(currents), keys=keys,
            )
            for pair, to in zip(pairs, answers):
                _, current_id, current = batch[pair]
                if to["send"] == "wait" or (to["send"] == "reseal" and to["key"] != current_id):
                    # Review c78fd19: this went out under the retired key, which
                    # the removed member still reads.
                    out[pair] = FolderKeyNotHeld(
                        f"Folder {pair[1]} has a new key this device does not hold yet; "
                        "the change waits. Sync again."
                    )
                elif to["send"] == "reseal":
                    out[pair] = (current_id, current)
        return out
