"""Push: collect the vault objects with a queued write (spec 8.2).

Part of SyncClient (sync_client.py), split out of sync_push.py without a
change of behaviour (review d615826 R6-H: no sync module past its limit).
"""

from __future__ import annotations

import hashlib

from . import outbox, pending_states
from .lost_log_key import forget_superseded_own_keys
from .personal_root import dek_parent_ref, personal_root_ids
from .own_text import typed
from .queued_base import carried_by_delete
from .schema import row_payload, row_payload_hash
from .sync_common import DETACHED_DEKS_META, RESEED_ARCHIVES_META, logger


class CollectMixin:
    """SyncClient methods: collect the vault objects a push sends."""

    def _carries(self, row) -> dict:
        """{encrypted_meta, encrypted_data, parent} of the request for a folder or item.

        A delete carries the text and the folder of the copy it was made on
        (package 3.2, section 5): nobody gets a text he did not have already,
        nothing has to be opened or sealed for it, and nothing in it is over
        the server's limit (review d150605 N5). What was typed stays in the row,
        for a restore on this device. A re-key's rows go as it sealed them, and so
        does a delete only sent again, after the server lost it."""
        carried = carried_by_delete(self._db, row)
        if carried is None or not typed(self._dek_mgr, row["id"])[0] or (
                row["id"] in (pending_states.rekey_batch(self._db).get("object_ids") or [])):
            return {key: row[key] for key in ("encrypted_meta", "encrypted_data", "parent")}
        return {"encrypted_meta": carried["meta"], "encrypted_data": carried["data"], "parent": carried["parent"]}

    def _carried_hash(self, row) -> str:
        carried = self._carries(row)
        return row_payload_hash(carried["encrypted_meta"], carried["encrypted_data"])

    def _row_object(self, row, object_type: str) -> dict:
        """The object of a folder's or item's row, or the one made for this very
        row before. The number alone does not say so: a row can come to the
        same number twice with other content."""
        carried, cached = self._carries(row), self._push_cache.get(row["id"])
        payload = row_payload(carried["encrypted_meta"], carried["encrypted_data"])
        if cached is None or [cached[k] for k in ("version", "is_deleted", "parent_ref", "payload_hash")] != [
                row["version"], row["is_deleted"], carried["parent"], hashlib.sha256(payload).hexdigest()]:
            cached = self._push_cache[row["id"]] = self._make_sync_object(
                id=row["id"], object_type=object_type, payload=payload, parent_ref=carried["parent"],
                version=row["version"], is_deleted=row["is_deleted"])
        return cached

    def _collect_dirty_objects(self) -> list[dict]:
        """Collect the vault objects with a queued write (outbox order) for push."""
        rows = {table: self._db.fetchall(
            f"SELECT t.id, t.{parent} AS parent, t.encrypted_meta, {data} AS encrypted_data, t.version, t.is_deleted, "
            f"t.base_version, t.base_hash FROM {table} t JOIN outbox o ON o.kind = 'write' AND o.object_id = t.id "
            "ORDER BY o.seq")
            for table, parent, data in (("nodes", "parent_id", "NULL"), ("entries", "node_id", "t.encrypted_data"))}
        # Parent before child: the server refuses a live node below a folder it
        # does not hold yet (review d150605 #1), e.g. a folder moved into a new one.
        objects = self._order_pulled_objects([self._row_object(row, "node") for row in rows["nodes"]])
        # Entries (length-prefixed binary format)
        objects += [self._row_object(row, "entry") for row in rows["entries"]]

        # R13 d12-sa1 (review): not a key made here as interim admin that
        # the server refused and the team log has moved past.
        superseded = forget_superseded_own_keys(self)
        # Root, audit and tier-2 DEKs have no dirty owner node, so track which
        # DEK versions the server already holds instead of relying on nodes.
        pushed_dek_versions = self._db.get_meta_json("pushed_dek_versions") or {}
        if self._dek_mgr is not None:
            self._dek_mgr.mend_rows()
        rows = self._db.fetchall(
            "SELECT d.id, d.node_id, d.scope, d.encrypted_dek, d.version, "
            f"{outbox.queued('n')} AS node_dirty "
            "FROM deks d LEFT JOIN nodes n ON d.node_id = n.id"
        )
        foreign_dek_ids = set(self._db.get_meta_json("foreign_dek_ids") or [])
        detached = self._db.get_meta_json(DETACHED_DEKS_META) or {}
        personal_tops = None
        for row in rows:
            obj_id = row["id"]
            if obj_id in foreign_dek_ids or obj_id in superseded:
                continue
            if row["node_dirty"] != 1 and pushed_dek_versions.get(obj_id) == row["version"]:
                continue
            if self._dek_mgr is not None and not self._dek_mgr.can_unwrap(obj_id, row["encrypted_dek"], row["version"]):
                continue  # SPEC G4: a copy that opens nothing goes nowhere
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
                # Stateful test SM64: a DEK detached from a folder this device
                # does not have still names it on the server; a re-wrap sent
                # without it erased the folder's binding.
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
