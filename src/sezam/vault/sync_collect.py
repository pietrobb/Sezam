"""Push: collect the vault objects with a queued write (spec 8.2).

Part of SyncClient (sync_client.py), split out of sync_push.py without a
change of behaviour (review d615826 R6-H: no sync module past its limit).
"""

from __future__ import annotations

import struct

from ..crypto.aead import BlobKind, encrypt, parse_envelope
from ..models import EntryData, bytes_to_ulid, ulid_to_bytes
from . import outbox, pending_states
from .lost_log_key import forget_superseded_own_keys
from .personal_root import dek_parent_ref, personal_root_ids
from .sealed import open_sealed
from .sync_common import DETACHED_DEKS_META, RESEED_ARCHIVES_META, logger
from .sync_limits import payload_too_large


class CollectMixin:
    """SyncClient methods: collect the vault objects a push sends."""

    def _emptied_tombstone_data(self, entry_id: str, meta_blob: bytes, version: int) -> bytes:
        """No fields, sealed like the tombstone's meta (review d150605 N5).

        A tombstone carried the entry's whole content, so deleting an entry
        over the server's 1 MiB limit was refused like the entry itself and
        stayed unsent for good. Its content never reached the server; the
        local row keeps it, so a restore on this device still has it.
        """
        dek_id = parse_envelope(meta_blob).dek_id
        dek = self._dek_mgr.unlock_dek(bytes_to_ulid(dek_id))
        sealed_at = open_sealed(
            meta_blob, dek, entry_id, version, BlobKind.ENTRY_META, deleted=True
        )[1]
        return encrypt(
            plaintext=EntryData(fields=[]).to_json(), dek=dek, dek_id=dek_id,
            object_id=ulid_to_bytes(entry_id), version=sealed_at,
            blob_kind=BlobKind.ENTRY_DATA,
        )

    def _collect_dirty_objects(self) -> list[dict]:
        """Collect the vault objects with a queued write (outbox order) for push."""
        objects = []

        rows = self._db.fetchall(
            "SELECT n.id, n.parent_id, n.encrypted_meta, n.dek_id, n.version, n.is_deleted "
            "FROM nodes n JOIN outbox o ON o.kind = 'write' AND o.object_id = n.id "
            "ORDER BY o.seq"
        )
        for row in rows:
            obj_id = row["id"]
            cached = self._push_cache.get(obj_id)
            if (
                cached is not None
                and cached["version"] == row["version"]
                and cached["is_deleted"] == row["is_deleted"]
            ):
                objects.append(cached)
                continue
            payload = row["encrypted_meta"]
            obj = self._make_sync_object(
                id=obj_id,
                object_type="node",
                payload=payload,
                parent_ref=row["parent_id"],
                version=row["version"],
                is_deleted=row["is_deleted"],
            )
            self._push_cache[obj_id] = obj
            objects.append(obj)
        # Parent before child: the server refuses a live node below a folder it
        # does not hold yet (review d150605 #1), e.g. a folder moved into a new one.
        objects = self._order_pulled_objects(objects)

        # Entries (length-prefixed binary format)
        rows = self._db.fetchall(
            "SELECT e.id, e.node_id, e.encrypted_meta, e.encrypted_data, e.version, e.is_deleted "
            "FROM entries e JOIN outbox o ON o.kind = 'write' AND o.object_id = e.id "
            "ORDER BY o.seq"
        )
        for row in rows:
            obj_id = row["id"]
            cached = self._push_cache.get(obj_id)
            if (
                cached is not None
                and cached["version"] == row["version"]
                and cached["is_deleted"] == row["is_deleted"]
            ):
                objects.append(cached)
                continue
            # Encode: u32be(len(encrypted_meta)) + encrypted_meta + encrypted_data
            meta_bytes = bytes(row["encrypted_meta"])
            data_bytes = bytes(row["encrypted_data"])
            payload = struct.pack(">I", len(meta_bytes)) + meta_bytes + data_bytes
            if row["is_deleted"] and payload_too_large(len(payload)):
                data_bytes = self._emptied_tombstone_data(obj_id, meta_bytes, row["version"])
                payload = struct.pack(">I", len(meta_bytes)) + meta_bytes + data_bytes
            obj = self._make_sync_object(
                id=obj_id,
                object_type="entry",
                payload=payload,
                parent_ref=row["node_id"],
                version=row["version"],
                is_deleted=row["is_deleted"],
            )
            self._push_cache[obj_id] = obj
            objects.append(obj)

        # Password rotation re-wraps every active DEK, including root/audit DEKs
        # that have no dirty node. Until that epoch is accepted, send all of them.
        key_epoch = int(self._db.get_meta("key_epoch") or "0")
        last_pushed_key_epoch = pending_states.last_pushed_key_epoch(self._db)
        # R13 d12-sa1 (review): not a key made here as interim admin that
        # the server refused and the team log has moved past.
        superseded = forget_superseded_own_keys(self)
        # Root, audit and tier-2 DEKs have no dirty owner node, so track which
        # DEK versions the server already holds instead of relying on nodes.
        pushed_dek_versions = self._db.get_meta_json("pushed_dek_versions") or {}
        rows = self._db.fetchall(
            "SELECT d.id, d.node_id, d.scope, d.encrypted_dek, d.version, "
            f"{outbox.queued('n')} AS node_dirty "
            "FROM deks d LEFT JOIN nodes n ON d.node_id = n.id"
        )
        rewrap_all = key_epoch > last_pushed_key_epoch
        foreign_dek_ids = set(self._db.get_meta_json("foreign_dek_ids") or [])
        detached = self._db.get_meta_json(DETACHED_DEKS_META) or {}
        personal_tops = None
        for row in rows:
            obj_id = row["id"]
            if obj_id in foreign_dek_ids or obj_id in superseded:
                continue
            if not (
                rewrap_all
                or row["node_dirty"] == 1
                or pushed_dek_versions.get(obj_id) != row["version"]
            ):
                continue
            cached = self._push_cache.get(obj_id)
            if cached is not None and cached["version"] == row["version"]:
                objects.append(cached)
                continue
            # TL7: a key in a personal root's tree (the root's own, a tier-2
            # item's) names no folder, as the web's does; the server takes a
            # member's key only so.
            if personal_tops is None and row["scope"] in ("personal", "tier2") and row["node_id"]:
                personal_tops = set(personal_root_ids(self._db, self._dek_mgr))
            obj = self._make_sync_object(
                id=obj_id,
                object_type="dek",
                payload=row["encrypted_dek"],
                # Stateful test SM64: a DEK detached from its GC-collected
                # folder still names it on the server. Sent without it, the
                # resend of a landed key change was no identical retry and
                # refused for good; a re-wrap erased the folder's binding.
                parent_ref=dek_parent_ref(self._db, row, detached, personal_tops or ()),
                version=row["version"],
            )
            # Unsigned label so a full resync can tell root/audit/tier-2 DEKs
            # apart (the server only stores and returns it).
            obj["scope"] = row["scope"]
            self._push_cache[obj_id] = obj
            objects.append(obj)

        # Access envelopes the server does not hold yet. Capability review of
        # #284: they went only while their folder node was dirty, and a split
        # push (or a grant during a push) marked the folder clean before the
        # envelope landed - the grant stayed on this device for good.
        rows = self._db.fetchall(
            "SELECT ae.id, ae.dek_id, ae.user_id, ae.created_by, "
            "ae.access_level, ae.encrypted_dek "
            "FROM access_envelopes ae JOIN outbox o ON o.kind = 'envelope' "
            "AND o.object_id = ae.id AND o.state = 'queued' ORDER BY o.seq"
        )
        grants = self.pending_team_grants()
        for row in rows:
            if row["id"] not in grants:  # a queued grant goes in its own atomic request
                objects.append(self._envelope_object(row))

        # Audit records are append-only; queued ones go in queue order, parents first.
        rows = outbox.parents_first(self._db.fetchall(
            "SELECT a.id, a.parent_ids, a.actor_id, a.action, "
            "a.encrypted_details, a.timestamp, a.signature "
            "FROM audit_log a JOIN outbox o ON o.kind = 'audit' AND o.object_id = a.id "
            "AND o.state = 'queued' ORDER BY o.seq"
        ))
        for row in rows:
            obj_id = row["id"]
            if (
                row["action"] == "sync_pull"
                and bytes(row["signature"]) == b"\x00" * 64
            ):
                logger.error(
                    "Quarantining unverifiable legacy audit record %s", obj_id
                )
                outbox.refuse(self._db, outbox.AUDIT, obj_id)
                continue
            if obj_id in self._push_cache:
                objects.append(self._push_cache[obj_id])
                continue
            payload = self._serialize_audit_row(row)
            try:
                self._verify_audit_payload(obj_id, payload)
            except ValueError as exc:
                if row["actor_id"] == self._user_id:
                    raise
                # Review a159e97 H11 (regression of 3d59ab3): another account's
                # record a restored server lost, signed with a key the server
                # no longer has for them (an identity rotation it lost too).
                # Sent again it failed every push of this device for good,
                # full resync included. Not this device's to vouch for: it is
                # left out, as the server would refuse it anyway.
                logger.warning(
                    "Not sending again audit record %s of %s: %s", obj_id, row["actor_id"], exc
                )
                outbox.sent(self._db, outbox.AUDIT, obj_id)
                continue
            obj = self._make_sync_object(
                id=obj_id,
                object_type="audit",
                payload=payload,
                version=2,
            )
            self._push_cache[obj_id] = obj
            objects.append(obj)

        # A re-key is persisted as one exact sync unit so retries remain
        # all-or-nothing across process restarts.
        pending_rekey = pending_states.rekey_batch(self._db)
        collected_ids = {obj["id"] for obj in objects}

        # A reseed re-sends archived DEKs too: normally only a re-key does.
        archive_ids = list(pending_rekey.get("archive_ids", [])) + list(
            self._db.get_meta_json(RESEED_ARCHIVES_META) or []
        )
        for archive_id in archive_ids:
            if archive_id in collected_ids:
                continue
            row = self._db.fetchone(
                "SELECT id, replaced_by, encrypted_dek, version "
                "FROM dek_archive WHERE id = ?",
                (archive_id,),
            )
            if row:
                obj = self._make_sync_object(
                    id=row["id"],
                    object_type="dek_archive",
                    payload=row["encrypted_dek"],
                    parent_ref=row["replaced_by"],
                    version=row["version"],
                )
                self._push_cache[archive_id] = obj
                objects.append(obj)
                collected_ids.add(archive_id)

        for audit_id in pending_rekey.get("audit_ids", []):
            if audit_id in collected_ids:
                continue
            row = self._db.fetchone(
                "SELECT id, parent_ids, actor_id, action, encrypted_details, "
                "timestamp, signature FROM audit_log WHERE id = ?",
                (audit_id,),
            )
            if row:
                payload = self._serialize_audit_row(row)
                self._verify_audit_payload(audit_id, payload)
                obj = self._make_sync_object(
                    id=row["id"],
                    object_type="audit",
                    payload=payload,
                    version=2,
                )
                self._push_cache[audit_id] = obj
                objects.append(obj)
                collected_ids.add(audit_id)

        for tombstone in pending_rekey.get("envelope_tombstones", []):
            obj_id = tombstone["id"]
            if obj_id in collected_ids:
                continue
            obj = self._make_sync_object(
                id=obj_id,
                object_type="envelope",
                payload=bytes.fromhex(tombstone["encrypted_dek"]),
                parent_ref=tombstone["dek_id"],
                target_user_id=tombstone["user_id"],
                access_level=tombstone["access_level"],
                version=2,
                is_deleted=1,
            )
            self._push_cache[obj_id] = obj
            objects.append(obj)
            collected_ids.add(obj_id)

        return objects
