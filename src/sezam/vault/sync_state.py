"""Sync checkpoint, rollback check, per-object base versions (spec 8.3) and folders revived for unsent work.

Part of SyncClient (sync_client.py); split out without a change of behaviour.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import BlobKind, decrypt, encrypt, parse_envelope
from ..models import bytes_to_ulid, new_ulid, ulid_to_bytes

from . import outbox, pending_states, queued_base, sync_core
from .schema import row_payload, row_payload_hash
from .sealed import open_sealed
from .sync_common import (
    _CHECKPOINT_META_KEY,
    COMMIT_ANCHOR_META,
    compute_state_hash,
    logger,
    STATE_HASH_VERSION,
    SyncRollbackWarning,
)


class SyncStateMixin:
    """SyncClient methods: sync checkpoint, rollback check, per-object base versions, revived folders."""

    # This pull found a push answer's anchor wrong (_settle_push_anchor); its own replaces it.
    _push_answer_was_wrong = False

    def _forget_session(self) -> None:
        """Drop what this session learned under the keys it signed in with.

        R16-Z SM26b: the ring loaded before the server went back named this
        device's key as the account's: the rotation's lists came out empty and
        the server refused it with key_vouchers_incomplete.
        """
        self._token = None
        self._push_cache.clear()
        self._signing_key_rings.pop(self._user_id, None)

    # ── Sync Checkpoint (spec 8.3) ──

    def _compute_state_hash(self) -> str:
        """Compute state_hash (sync_common.compute_state_hash) over all local
        vault objects with their parent and deleted flag (R17-N1).

        Includes every locally represented sync object, including tombstones,
        access envelopes, DEK archives, and audit records.
        """
        return compute_state_hash(self._local_objects())

    def _held_entries(self) -> set[tuple[str, int, str]]:
        """(id, version, digest) of every server copy this device holds
        (goal #443: what it may vouch for under the account's current key).

        R17-N1: the digest of the message its signer signed (held_signed,
        written when the copy verified or the server took it), and only while
        the copy held is that version and payload: what the server serves
        again with other signed fields matches none.

        A queued row is its server copy only when a conflict keeps one; a
        version this device made and has not sent is none (R16-Z: a voucher of
        an unsent tombstone let a retired key sign that version live), but
        the server copy that version builds on stays held (R17-P1: a folder
        restored here after its sent deletion left the deletion out of the
        identity rotation's lists, and the server refused every push)."""
        unsent = {
            row["object_id"] for row in self._db.fetchall(
                "SELECT object_id FROM outbox WHERE kind = 'write' AND object_id NOT IN "
                "(SELECT object_id FROM sync_conflicts)"
            )
        }
        signed: dict[str, list] = {}
        for row in self._db.fetchall("SELECT object_id, version, payload_hash, digest FROM held_signed"):
            signed.setdefault(row["object_id"], []).append(
                (row["version"], row["payload_hash"], row["digest"])
            )
        bases = self._all_bases() if unsent else {}
        dead = self._dek_mgr.unopened() if self._dek_mgr is not None else ()
        out = set()
        local = set()
        for obj_id, version, payload, _parent, is_deleted, *_signed in self._local_objects():
            if obj_id in dead:
                continue  # SPEC G4: its row stayed as it was; what the server has is the copy that verified
            local.add(obj_id)
            if obj_id not in signed:
                continue
            if obj_id in unsent:
                if obj_id not in bases:
                    continue
                version, payload_hash = bases[obj_id][0], str(bases[obj_id][1]).lower()
            else:  # a deleted row can keep what was typed here (queued_base.served_hash)
                payload_hash = None if is_deleted else hashlib.sha256(payload).hexdigest()
            out.update(
                (obj_id, version, digest) for held_version, held_hash, digest in signed[obj_id]
                if held_version == version and payload_hash in (None, held_hash)
            )
        # A copy with no such row here is held as the message it verified or
        # the server took: an envelope withdrawn here (that digest names the
        # deleted flag, no live version matches it; it keeps the live version
        # it withdrew, _hold_signed), or one the cache lost. Review 10
        # follow-up (rotation_reissues_from_log_for_first_receipt, a device
        # that synced before its grant): the lost envelope was vouched for by
        # no list and the server refused the identity rotation for good.
        for obj_id, held in signed.items():
            if obj_id not in local and obj_id not in unsent:
                out.update((obj_id, version, digest) for version, _hash, digest in held)
        return out

    def _local_objects(self) -> list[tuple[str, int, bytes, Optional[str], int, str, Optional[str]]]:
        """(id, version, payload, parent_ref, is_deleted, object_type,
        target_user_id) of every locally represented sync object, as the
        server holds it (a queued row's server copy)."""
        objects: list[tuple[str, int, bytes, Optional[str], int, str, Optional[str]]] = []
        server_shadows = {
            row["object_id"]: row
            for row in self._db.fetchall(
                "SELECT object_id, object_type, server_version, server_payload, server_parent_ref, "
                "server_is_deleted FROM sync_conflicts"
            )
        }

        def shadowed(row) -> bool:
            shadow = server_shadows.get(row["id"]) if row["queued"] else None
            if shadow:
                objects.append((
                    row["id"], shadow["server_version"], bytes(shadow["server_payload"]),
                    shadow["server_parent_ref"], shadow["server_is_deleted"], shadow["object_type"], None,
                ))
            return bool(shadow)

        # Nodes: payload = encrypted_meta
        for row in self._db.fetchall(
            "SELECT id, parent_id, version, is_deleted, encrypted_meta, "
            f"{outbox.queued('nodes')} AS queued FROM nodes"
        ):
            if not shadowed(row):
                objects.append((
                    row["id"], row["version"], bytes(row["encrypted_meta"]),
                    row["parent_id"], row["is_deleted"], "node", None,
                ))

        # Entries: schema.row_payload
        for row in self._db.fetchall(
            "SELECT id, node_id, version, is_deleted, encrypted_meta, encrypted_data, "
            f"{outbox.queued('entries')} AS queued FROM entries"
        ):
            if not shadowed(row):
                payload = row_payload(row["encrypted_meta"], row["encrypted_data"])
                objects.append((row["id"], row["version"], payload, row["node_id"], row["is_deleted"], "entry", None))

        # DEKs (parent: the folder) and archived DEKs (parent: the successor):
        # payload = encrypted_dek
        for table, parent, object_type in (("deks", "node_id", "dek"), ("dek_archive", "replaced_by", "dek_archive")):
            for row in self._db.fetchall(f"SELECT id, version, encrypted_dek, {parent} AS parent FROM {table}"):
                objects.append((row["id"], row["version"], bytes(row["encrypted_dek"]), row["parent"], 0, object_type, None))

        # Access envelopes: payload = encrypted_dek, parent: the key, target:
        # the user, protocol version = 1
        for row in self._db.fetchall("SELECT id, dek_id, user_id, encrypted_dek FROM access_envelopes"):
            objects.append((row["id"], 1, bytes(row["encrypted_dek"]), row["dek_id"], 0, "envelope", row["user_id"]))

        # Audit objects hash the complete canonical signed record, not only details.
        for row in self._db.fetchall(
            "SELECT id, parent_ids, actor_id, action, encrypted_details, timestamp, "
            "signature FROM audit_log"
        ):
            objects.append((row["id"], 2, self._serialize_audit_row(row), None, 0, "audit", None))
        return objects

    def _get_checkpoint_dek(self) -> tuple[Optional[str], Optional[bytearray]]:
        """Get the audit DEK for checkpoint encryption.

        Returns (dek_id, raw_dek) or (None, None) if DEK manager not set.
        """
        if self._dek_mgr is None:
            return None, None
        try:
            return self._dek_mgr.get_audit_dek()
        except (KeyError, Exception):
            logger.warning("Audit DEK not available for checkpoint encryption")
            return None, None

    @staticmethod
    def _checkpoint_record(commit_seq: int, state_hash: str) -> dict:
        return {
            "last_sync_seq": commit_seq,
            "state_hash": state_hash,
            "state_v": STATE_HASH_VERSION,
            "timestamp": int(time.time() * 1000),
        }

    def _save_sync_checkpoint(self, commit_seq: int, state_hash: str) -> None:
        """Encrypt and store sync checkpoint in vault_meta.

        Checkpoint JSON:
        {
          "last_sync_seq": <int>,
          "state_hash": "<hex>",
          "timestamp": <unix_ms>
        }

        Encrypted with audit DEK, base64-encoded for TEXT storage.
        """
        checkpoint = self._checkpoint_record(commit_seq, state_hash)
        checkpoint_json = json.dumps(checkpoint, separators=(",", ":")).encode("utf-8")

        dek_id, dek = self._get_checkpoint_dek()
        if dek_id is not None and dek is not None:
            # Encrypt checkpoint with audit DEK
            checkpoint_obj_id = new_ulid()
            encrypted = encrypt(
                plaintext=checkpoint_json,
                dek=dek,
                dek_id=ulid_to_bytes(dek_id),
                object_id=ulid_to_bytes(checkpoint_obj_id),
                version=1,
                blob_kind=BlobKind.AUDIT_DETAILS,
            )
            # Store as: object_id(26-char ULID) + ":" + base64(encrypted_blob)
            encoded = checkpoint_obj_id + ":" + base64.b64encode(encrypted).decode("ascii")
            self._db.set_meta(_CHECKPOINT_META_KEY, encoded)
        else:
            raise RuntimeError(
                "Cannot store sync checkpoint without the audit DEK"
            )

    def _load_sync_checkpoint(self) -> Optional[dict]:
        """Load and decrypt sync checkpoint from vault_meta.

        Returns the checkpoint dict or None if not found.
        """
        raw = self._db.get_meta(_CHECKPOINT_META_KEY)
        if not raw:
            return None

        try:
            if raw.startswith("plain:"):
                raise SyncRollbackWarning(
                    "Refusing unauthenticated plaintext sync checkpoint"
                )

            # Encrypted format: object_id(26 chars) + ":" + base64(encrypted_blob)
            colon_pos = raw.index(":")
            checkpoint_obj_id = raw[:colon_pos]
            encrypted_blob = base64.b64decode(raw[colon_pos + 1:])

            dek_id, dek = self._get_checkpoint_dek()
            if dek_id is None or dek is None:
                logger.warning("Cannot decrypt checkpoint: no DEK manager")
                return None

            checkpoint_json = decrypt(
                envelope_blob=encrypted_blob,
                dek=dek,
                object_id=ulid_to_bytes(checkpoint_obj_id),
                version=1,
            )
            return json.loads(checkpoint_json)
        except SyncRollbackWarning:
            raise
        except Exception:
            logger.exception("Failed to load sync checkpoint")
            return None

    def _check_rollback(self, new_seq: int, new_state_hash: str, *, served: bool = True) -> None:
        """Compare the state after a pull with the stored checkpoint (the
        decision is the shared core's ``check_state``).

        Raises SyncRollbackWarning if commit_seq went backwards or the state
        at an unchanged seq differs. ``served``: the reply brought objects the
        server sent now, not only writes re-judged here.
        """
        old_checkpoint = self._load_sync_checkpoint()
        old_seq = (old_checkpoint or {}).get("last_sync_seq", 0)
        old_hash = (old_checkpoint or {}).get("state_hash", "")
        if old_checkpoint is not None and old_checkpoint.get("state_v") != STATE_HASH_VERSION:
            # R11 part 3: no formula from before R17-N1.
            raise RuntimeError(
                "This vault's sync checkpoint is from an older Sezam. Create the vault anew "
                "and sync it from the server."
            )
        verdict = sync_core.call(
            "check_state",
            stored=None if old_checkpoint is None else {"seq": old_seq, "state_hash": old_hash},
            candidate={"max_commit_seq": new_seq, "state_hash": new_state_hash, "served": served},
        )["state"]
        if verdict == "rollback":
            msg = (
                f"Sync rollback detected: server commit_seq {new_seq} "
                f"< stored checkpoint seq {old_seq}"
            )
            logger.error(msg)
            raise SyncRollbackWarning(msg)
        if verdict == "mismatch":
            msg = (
                f"Sync state mismatch at seq {new_seq}: "
                f"computed hash {new_state_hash[:16]}... "
                f"!= stored hash {old_hash[:16]}..."
            )
            logger.error(msg)
            raise SyncRollbackWarning(msg)

    def _commit_anchor(self) -> tuple[int, Optional[str]]:
        """The highest commit_seq this device saw committed, and its server token."""
        anchor = json.loads(self._db.get_meta(COMMIT_ANCHOR_META) or "{}")
        return int(anchor.get("seq") or 0), anchor.get("token")

    def _advance_commit_anchor(self, seq: int, token: Optional[str], *, reset: bool = False) -> None:
        """A pull reply's or a full resync's anchor. It replaces a push
        answer's (see _anchor_push) also at the same seq, when it names the
        very commit, and at a lower one when _settle_push_anchor found the
        answer wrong: the reply was applied on the anchor before that push."""
        held = json.loads(self._db.get_meta(COMMIT_ANCHOR_META) or "{}")
        named = "before" in held and bool(token) and (seq, token) == (int(held.get("seq") or 0), held.get("token"))
        if reset or named or self._push_answer_was_wrong or seq > int(held.get("seq") or 0):
            self._db.set_meta(COMMIT_ANCHOR_META, json.dumps({"seq": seq, "token": token}))
        self._push_answer_was_wrong = False

    def _anchor_push(self, resp: dict, objects: list[dict], only_objects: bool) -> None:
        """The anchor after a push the server answered: the highest commit_seq
        the answer names and its commit token, as before.

        R13 deep d12-tl1 (INV-3, INV-7): both come from one unsigned answer.
        One with a wrong commit_seq (or token) left an anchor no server holds;
        every later honest pull read it as a server that went back (R11-P0-4's
        second question asks about the same anchor) and only a full resync,
        which sets unsent work aside, led on. Until a pull reply confirms it,
        such an anchor keeps beside it the anchor it replaced (``before``) and
        the signature of every object sent since (``sent``), for
        _settle_push_anchor. ``sent`` is None when a push carried more than
        objects (team log records): no pull list shows those.
        """
        accepted = {acc.get("id"): acc.get("commit_seq") for acc in resp.get("accepted") or []}
        seq = max((s for s in accepted.values() if isinstance(s, int)), default=0)
        held = json.loads(self._db.get_meta(COMMIT_ANCHOR_META) or "{}")
        ahead = seq > int(held.get("seq") or 0)
        if not accepted or not (ahead or "before" in held):
            return
        unconfirmed = "before" in held
        before = held["before"] if unconfirmed else {"seq": int(held.get("seq") or 0), "token": held.get("token")}
        sent = held.get("sent") if unconfirmed else {}
        signed = {obj["id"]: obj.get("signature") for obj in objects if obj["id"] in accepted}
        if sent is None or not only_objects or len(signed) != len(accepted) or not all(signed.values()):
            sent = None
        else:
            sent = {**sent, **signed}
        anchor = {"seq": seq, "token": resp.get("commit_token")} if ahead else {
            "seq": int(held.get("seq") or 0), "token": held.get("token")}
        self._db.set_meta(COMMIT_ANCHOR_META, json.dumps({**anchor, "before": before, "sent": sent}))

    def _settle_push_anchor(self, resp: dict, verdict: str, since: int, last_seq: int) -> tuple[dict, str]:
        """A pull the gate read as a rollback (twice) against an anchor only a
        push answer named: was it the answer that was wrong?

        The server is asked about the anchor from before those pushes. If it
        still holds that commit as this device saw it (the core's gate) and
        its list holds every object sent since exactly as this device signed
        it, it lost nothing this device saw or sent: the reply is applied as
        one that matched, and the pull's own anchor replaces the push answer's
        in the transaction that applies it (_advance_commit_anchor). Anything
        else is the rollback it looked like: a server that went back to before
        one of those pushes does not hold what it brought
        (tests/test_r13_push_answer_is_no_rollback.py). A failed request fails
        the pull; nothing is decided on it.
        """
        self._push_answer_was_wrong = False
        held = json.loads(self._db.get_meta(COMMIT_ANCHOR_META) or "{}")
        before, sent = held.get("before"), held.get("sent")
        if verdict != "reissued" or not before or not sent or (last_seq and not before.get("token")):
            return resp, verdict
        from .sync_pull import pull_gate

        again = self._fetch_pull_pages(since, check=(int(before.get("seq") or 0), before.get("token")))
        served = {obj.get("id"): obj.get("client_signature") for obj in again.get("objects") or []}
        if pull_gate(last_seq, before.get("token"), again, rollback_pending=False, recheck=True) != "apply" or any(
            served.get(obj_id) != signature for obj_id, signature in sent.items()
        ):
            return resp, verdict
        self._push_answer_was_wrong = True
        logger.warning(
            "The server does not hold commit_seq %s as its push answer named it, but it holds this "
            "device's checkpoint and all %d object(s) sent since: the answer was wrong, not a rollback",
            held.get("seq"), len(sent),
        )
        return again, "apply"

    def _set_base(
        self, object_id: str, version: int, payload_hash: str, *, own: bool = False,
        parent: Optional[str] = None,
    ) -> None:
        """This device's copy of the object now builds on server copy
        (``version``, ``payload_hash``) — docs/SYNC_SINGLE_SOURCE.md point 1.

        ``own``: the server holds this device's own write of ``version``.
        ``parent``: that copy's parent_ref ('' none; None not known here).
        """
        for table in ("nodes", "entries"):
            self._db.execute(
                f"UPDATE {table} SET base_version = ?, base_hash = ?, base_parent = ? WHERE id = ?",
                (version, payload_hash, parent, object_id),
            )
        # The row of ``version`` itself stays: it tells this device's write of
        # that version from another one a restored server took (SM13). On top
        # of its own write, this device keeps what it sent since the last copy
        # it took from another device (SM17): a restore can lose all of it.
        keep_from = self._sent_from(object_id, version) if own else version
        self._db.execute(
            "DELETE FROM object_sent_version WHERE object_id = ? AND version < ?",
            (object_id, keep_from),
        )
        self._db.execute(
            "DELETE FROM object_sent_base WHERE object_id = ? AND version "
            + ("< ?" if own else "<= ?"),
            (object_id, keep_from),
        )

    def _sent_from(self, object_id: str, version: int) -> int:
        """The version of another device's copy this device's write of ``version`` stems from."""
        row = self._db.fetchone(
            "SELECT base_version FROM object_sent_base WHERE object_id = ? AND version = ?",
            (object_id, version),
        )
        return version if row is None else row["base_version"]

    def _base(self, object_id: str) -> Optional[tuple[int, str]]:
        """The server copy (version, payload_hash) the local row builds on.

        A row with no queued write is that copy; one with a queued write keeps
        the copy the write was made on. None: never on the server (or no such row).
        """
        row = self._db.fetchone(
            f"SELECT version, is_deleted, {outbox.queued('nodes')} AS queued, base_version, base_hash, "
            "encrypted_meta, NULL AS encrypted_data FROM nodes WHERE id = ?",
            (object_id,),
        ) or self._db.fetchone(
            f"SELECT version, is_deleted, {outbox.queued('entries')} AS queued, base_version, base_hash, "
            "encrypted_meta, encrypted_data FROM entries WHERE id = ?",
            (object_id,),
        )
        if row is None:
            return None
        if not row["queued"]:
            return row["version"], queued_base.served_hash(self._db, object_id, row)
        if row["base_version"] is None:
            return None
        return row["base_version"], row["base_hash"]

    def _all_bases(self) -> dict[str, tuple[int, str]]:
        """``_base`` of every folder and entry that has one."""
        bases: dict[str, tuple[int, str]] = {}
        for table, data in (("nodes", "NULL"), ("entries", "encrypted_data")):
            for row in self._db.fetchall(
                f"SELECT id, version, {outbox.queued(table)} AS queued, base_version, "
                f"base_hash, encrypted_meta, {data} AS encrypted_data FROM {table}"
            ):
                if not row["queued"]:
                    bases[row["id"]] = (
                        row["version"],
                        row_payload_hash(row["encrypted_meta"], row["encrypted_data"]),
                    )
                elif row["base_version"] is not None:
                    bases[row["id"]] = (row["base_version"], row["base_hash"])
        return bases

    def _base_version(self, object_id: str) -> Optional[int]:
        base = self._base(object_id)
        return None if base is None else base[0]

    def _own_sent_version(self, object_id: str, version, payload_hash) -> bool:
        if not isinstance(version, int) or not payload_hash:
            return False
        return self._db.fetchone(
            "SELECT 1 FROM object_sent_version WHERE object_id = ? AND version = ? "
            "AND payload_hash = ?",
            (object_id, version, payload_hash),
        ) is not None

    def _work_on_left_rows_takes_their_base(self) -> None:
        """R13 ph5: a folder or item a full resync left as it was, unsent work
        with no queued write (RESYNC_LEFT_UNSENT_META), was changed here again.
        The queue took the row as it was left for the server copy the change
        builds on, a copy no server held: the server refused the change on
        every push and no pulled copy was its base. Its base is the server
        copy the work left was made on. In the caller's transaction."""
        left = self._db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META) or {}
        kept = {}
        for obj_id, (base_version, base_hash, left_version, left_hash, base_parent) in left.items():
            rebased = 0
            for table in ("nodes", "entries"):
                rebased += self._db.execute(
                    f"UPDATE {table} SET base_version = ?, base_hash = ?, base_parent = ? WHERE id = ? "
                    f"AND base_version = ? AND base_hash = ? AND {outbox.queued(table)}",
                    (base_version or None, base_hash or None, base_parent, obj_id, left_version, left_hash),
                ).rowcount
            if not rebased:
                kept[obj_id] = left[obj_id]
        if len(kept) != len(left):
            self._db.set_meta_json(pending_states.RESYNC_LEFT_UNSENT_META, kept)

    def _stamp_base_versions(self, objects: list[dict]) -> None:
        """Send folders and entries as changes of the server copy they were
        made on (stateful test SM1), and remember what was sent."""
        with self._db.transaction():
            self._work_on_left_rows_takes_their_base()
            for obj in objects:
                if obj["object_type"] not in ("node", "entry"):
                    continue
                found = self._base(obj["id"])
                if found is None:
                    # Never in step with the server: sent as a new object.
                    obj.pop("base_version", None)
                    obj.pop("base_payload_hash", None)
                else:
                    base, obj["base_payload_hash"] = found
                    obj["base_version"] = base
                    self._db.execute(
                        "INSERT OR REPLACE INTO object_sent_base (object_id, version, base_version) "
                        "VALUES (?, ?, ?)",
                        (obj["id"], obj["version"], self._sent_from(obj["id"], base)),
                    )
                self._db.execute(
                    "INSERT OR REPLACE INTO object_sent_version (object_id, version, payload_hash) "
                    "VALUES (?, ?, ?)",
                    (obj["id"], obj["version"], obj["payload_hash"]),
                )

    def _record_server_seq(self, object_id: str, commit_seq, modified_at=None) -> None:
        if isinstance(commit_seq, int) and commit_seq > 0:
            self._db.execute(
                "INSERT OR REPLACE INTO object_server_seq (object_id, commit_seq) VALUES (?, ?)",
                (object_id, commit_seq),
            )
        if isinstance(modified_at, int) and modified_at > 0:
            self._db.execute(
                "INSERT OR REPLACE INTO object_server_time (object_id, modified_at) VALUES (?, ?)",
                (object_id, modified_at),
            )
        else:
            # A push reply carries no server time: no older one stands for it.
            self._db.execute("DELETE FROM object_server_time WHERE object_id = ?", (object_id,))

    def _revive_folders_of_unsent(self) -> None:
        """Bring back a folder deleted elsewhere that holds unsent work.

        Capability review 100: another device deleted the folder while this
        one created or edited an item in it. The pulled tombstone (or a full
        resync's snapshot) left the unsent item below a deleted folder, which
        the server refuses on every push (review d150605 #1), so the item never
        left this device. The folder is restored one version above the
        tombstone, as the trash does, and goes out ahead of the item.
        """
        unopened: set[str] = set()
        try:
            self._revive_round(unopened)
        finally:
            # R18-H3: what stays below a folder this device cannot open is
            # named by 'status' (pending_states.UNOPENED_DELETED_FOLDERS_META).
            if sorted(unopened) != (self._db.get_meta_json(pending_states.UNOPENED_DELETED_FOLDERS_META) or []):
                self._db.set_meta_json(pending_states.UNOPENED_DELETED_FOLDERS_META, sorted(unopened))

    def _revive_round(self, unopened: set[str]) -> None:
        for _ in range(64):  # one level of folders per round
            parents = (
                f"SELECT e.node_id AS p FROM entries e WHERE {outbox.queued('e')} "
                "AND e.is_deleted = 0 AND e.node_id IS NOT NULL UNION "
                f"SELECT c.parent_id AS p FROM nodes c WHERE {outbox.queued('c')} "
                "AND c.is_deleted = 0 AND c.parent_id IS NOT NULL UNION "
                # Also above a folder that lives on in a deleted one: what is typed in
                # it was refused on every push ("sealed with another folder's team key").
                "SELECT f.parent_id FROM up JOIN nodes f ON f.id = up.p "
                "WHERE f.is_deleted = 0 AND f.parent_id IS NOT NULL"
            )
            rows = {row["id"]: row for row in self._db.fetchall(
                "SELECT n.id, n.encrypted_meta, n.version, "
                "(SELECT MAX(version) FROM object_sent_version s WHERE s.object_id = n.id) AS sent "
                f"FROM nodes n WHERE n.is_deleted = 1 AND n.id IN "
                f"(WITH RECURSIVE up(p) AS ({parents}) SELECT p FROM up)"
            ) if row["id"] not in unopened}
            work_in = list(rows)  # the deleted ones among the parents of queued work
            # docs/CORE_UNIFICATION.md U7e: which come back, at which version
            # (above every version this device sent too, R16-Z SM18), is the
            # core's (core/src/revive.rs).
            due = sync_core.call(
                "revive_folders", work_in=work_in,
                deleted=[{"id": i, "version": r["version"], "sent": r["sent"]} for i, r in rows.items()],
            )
            if not due:
                return
            if self._dek_mgr is None:
                raise RuntimeError("Unlock the vault to keep work in a folder deleted elsewhere")
            for revive in due:
                row = rows[revive["id"]]
                blob = bytes(row["encrypted_meta"])
                try:
                    dek_id = parse_envelope(blob).dek_id
                    dek = self._dek_mgr.unlock_dek(bytes_to_ulid(dek_id))
                    meta = open_sealed(
                        blob, dek, row["id"], row["version"], BlobKind.NODE_META, deleted=True
                    )[0]
                except (CryptoError, KeyError, ValueError) as exc:
                    # Review f474fc4 R18-H3: a key this device no longer opens
                    # (an envelope the log does not vouch for, a key replaced
                    # since) raised out of every sync; the new admin's revoke
                    # stayed pending. That folder stays deleted, the rest goes on.
                    unopened.add(row["id"])
                    logger.warning(
                        "Folder %s was deleted on another device and holds unsent work here, "
                        "but this device cannot open its key (%s); it stays deleted", row["id"], exc,
                    )
                    continue
                version = revive["version"]
                outbox.queue_write(self._db, row["id"])
                self._db.execute(
                    "UPDATE nodes SET encrypted_meta = ?, version = ?, is_deleted = 0 "
                    "WHERE id = ?",
                    (encrypt(
                        plaintext=meta, dek=dek, dek_id=dek_id,
                        object_id=ulid_to_bytes(row["id"]), version=version,
                        blob_kind=BlobKind.NODE_META,
                    ), version, row["id"]),
                )
                outbox.mark_revived(self._db, row["id"])
                logger.warning(
                    "Folder %s was deleted on another device but holds unsent work "
                    "here; it is kept and sent again", row["id"],
                )

    def _revived_ancestors(self, object_ids: set[str]) -> set[str]:
        """Revived folders not sent yet that hold one of the given objects.

        Stateful test (TeamLogMachine, p515 tl1): during a reseed's push the
        emptied server holds none of this device's folders, so every unsent
        folder above them counts. A pending re-key went first without its
        parent folder and was refused on every run ('parent folder is deleted
        or missing')."""
        revived = outbox.revived_folders(self._db)
        if (pending_states.reseed_state(self._db) or "").startswith("push "):
            revived |= {
                row["id"] for row in self._db.fetchall(
                    f"SELECT id FROM nodes WHERE is_deleted = 0 AND {outbox.queued('nodes')}")
            }
        found: set[str] = set()
        for obj_id in object_ids:
            row = self._db.fetchone(
                "SELECT parent_id AS p FROM nodes WHERE id = ? UNION ALL "
                "SELECT node_id AS p FROM entries WHERE id = ?", (obj_id, obj_id),
            )
            parent = row["p"] if row else None
            for _ in range(64):
                if parent is None or parent not in revived or parent in found:
                    break
                found.add(parent)
                row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (parent,))
                parent = row["parent_id"] if row else None
        return found
