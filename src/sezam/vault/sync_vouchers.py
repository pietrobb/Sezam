"""Key vouchers on the desktop (review e443cbc R15, goal #443, INV-3).

A retired identity key stays in its account's key ring so that what it signed
before the rotation still verifies. Which objects that is was decided by the
server's ``retired_seq`` and each object's ``commit_seq``: a server holding a
leaked retired key signed any object with it and served both numbers to a
device that had not pinned a bound (a new device, a full resync).

Now a retired key's signature counts only for an (id, version, digest of the
signed message, its signer and key: R17-N1) named by a voucher list (src/sezam/key_vouchers.py) signed by the current key
of the signer's account, of this device's own account, or of a current admin
of the verified team log, or held by this device itself. The identity rotation
of this device carries the lists, signed by the new key, of every live object
the old key signed (and of those the old key's lists named); the server
refuses a rotation that leaves one out. Lists come only with a rotation
(R11 part 3: the lists devices posted for rotations from before #443 are gone).
"""

from __future__ import annotations

import hashlib
import logging
from typing import Iterator, Optional

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .. import key_vouchers, teamlog
from . import pending_states, sync_core
from .personal_root import dek_parent_ref, personal_root_ids
from .sync_common import DETACHED_DEKS_META, keep_own_identity_archives

logger = logging.getLogger(__name__)

# Entries per list: a list of ~110 bytes per entry stays well under the
# server's 16 MiB body limit, with the rotation's batch beside it.
VOUCHERS_PER_LIST = 20_000


def _local_key(obj: dict) -> tuple:
    """The signed fields of a served copy, as VoucherMixin._held_locally keeps them."""
    return (
        obj.get("object_type"), obj.get("parent_ref"), obj.get("target_user_id"),
        int(bool(obj.get("is_deleted"))), obj.get("version", 1), str(obj.get("payload_hash", "")).lower(),
    )


def voucher_posters(signer_id: str, signer_key: Optional[str], user_id: str, signing_pk: Optional[str],
                    team_argument: dict, trusted: bool) -> list[tuple[str, str]]:
    """Whose voucher lists count for a retired key of ``signer_id``: (poster,
    key hex) pairs, the core's (core/src/trust.rs, R11-P2-1b). ``trusted``:
    team_log_trusted of the team ``team_argument`` names."""
    return [tuple(p) for p in sync_core.call(
        "key_voucher_posters", signer_id=signer_id, signer_key=signer_key, user_id=user_id,
        signing_pk=signing_pk, trusted=trusted, **team_argument,
    )]


class VoucherMixin:
    """Mixed into SyncClient."""

    def _hold_signed(self, obj: dict, signer_id: str, signing_pk: bytes) -> None:
        """R17-N1: the voucher entry of a server copy this device verified
        (pull) or the server took from it (push). In the caller's transaction."""
        entry = key_vouchers.object_entry(obj, signer_id, signing_pk)
        if entry is None:
            return
        payload_hash = str(obj["payload_hash"]).lower()
        # An envelope's withdrawal keeps the live version it withdrew: a server
        # restored from before it serves that version again, and this device's
        # identity rotation has to vouch for it (_held_entries names both).
        if not (obj.get("object_type") == "envelope" and obj.get("is_deleted")):
            self._db.execute(
                "DELETE FROM held_signed WHERE object_id = ? AND (version <> ? OR payload_hash <> ?)",
                (entry[0], entry[1], payload_hash),
            )
        self._db.execute(
            "INSERT OR IGNORE INTO held_signed (object_id, version, payload_hash, digest, retired) "
            "VALUES (?, ?, ?, ?, ?)",
            (entry[0], entry[1], payload_hash, entry[2], int(self._is_retired(signer_id, signing_pk))),
        )

    def _note_dropped_holds(self, held: dict) -> None:
        """R13 ph5: the copies 'pull --drop-held' drops stood where the server's
        own copy of those objects would have come in (a full resync or a pull
        took the rest and moved on). Dropped and forgotten, a copy this device
        held from before stayed stale for good: no delta serves what lies
        below its checkpoint. The next pull asks for them again. In the
        caller's transaction."""
        asked = dict(self._db.get_meta_json(pending_states.DROPPED_HELD_META) or {})
        for obj_id, obj in held.items():
            asked[obj_id] = str(obj.get("signature") or obj.get("client_signature") or "").lower()
        self._db.set_meta_json(pending_states.DROPPED_HELD_META, asked)

    def _asked_again_after_drop(self, served: list[dict]) -> list[dict]:
        """What the server's list from 0 holds now of the objects whose
        held-back copy was dropped (``_note_dropped_holds``), without what
        ``served`` brings anyway and without the very copy that was dropped
        (never waited for again: R11-P1-5, the drop is a way out). They are
        verified, held back or refused with the batch, as anything served."""
        self._asked_again_ids: set[str] = set()
        dropped = self._asked_again = self._db.get_meta_json(pending_states.DROPPED_HELD_META) or {}
        if not dropped:
            return []
        in_batch = {obj.get("id") for obj in served}
        again = [
            obj for obj in self._fetch_pull_pages(0)["objects"]
            if obj.get("id") in dropped and obj["id"] not in in_batch
            and str(obj.get("signature") or obj.get("client_signature") or "").lower() != dropped[obj["id"]]
        ]
        self._asked_again_ids = {obj["id"] for obj in again}
        return again

    def _asked_again_taken(self) -> set[str]:
        """Ids of what ``_asked_again_after_drop`` added to this pull's batch;
        the request is answered. In the pull's transaction: a batch that rolls
        back asks again. Applying them changes the state here at a commit_seq
        the checkpoint may already name, as a write judged again does."""
        if self._asked_again:
            # Without what another process dropped since this pull read the list.
            noted = self._db.get_meta_json(pending_states.DROPPED_HELD_META) or {}
            self._db.set_meta_json(pending_states.DROPPED_HELD_META, {
                i: s for i, s in noted.items() if self._asked_again.get(i) != s})
        return self._asked_again_ids

    def _hold_verified(self) -> None:
        """Keep the entries of what the last verification passed took."""
        verified, self._verified_entries = self._verified_entries, {}
        for obj, signer_id, signing_pk in verified.values():
            self._hold_signed(obj, signer_id, signing_pk)

    def _held_digests(self, obj_id: str, version: int) -> frozenset:
        """The entry digests of the held server copy at ``version`` (none if not held)."""
        self._held()
        return self._held_index.get((obj_id, version), frozenset())

    def _held(self) -> frozenset:
        if self._held_cache is None:
            self._held_cache = frozenset(self._held_entries())
            index: dict = {}
            for obj_id, version, digest in self._held_cache:
                index.setdefault((obj_id, version), set()).add(digest)
            self._held_index = {key: frozenset(value) for key, value in index.items()}
        return self._held_cache

    def _remember_retired_keys(self, user_id: str, response: dict) -> None:
        """The account's retired keys, and its current key whose lists count.

        ``response`` is /api/users/{id}/keys, already checked: its signing_pk
        is the pinned key (or, for this account, the local key or the one that
        authorized this device's pending rotation).
        """
        retired: set[bytes] = set()
        archives = response.get("archived_keys")
        for archive in archives if isinstance(archives, list) else []:
            if isinstance(archive, dict) and isinstance(archive.get("signing_pk"), str):
                retired.add(bytes.fromhex(archive["signing_pk"]))
        self._retired_keys[user_id] = frozenset(retired)
        if user_id == self._user_id and isinstance(archives, list):
            # A rotation another device made: a reseed from here sends it back.
            keep_own_identity_archives(self._db, archives)
        self._voucher_keys[user_id] = bytes.fromhex(response["signing_pk"])
        self._vouched_cache.clear()

    def _is_retired(self, user_id: str, signing_pk: bytes) -> bool:
        return bytes(signing_pk) in self._retired_keys.get(user_id, frozenset())

    def _lists_of(self, poster_id: str, key: Optional[bytes]) -> frozenset:
        """What the lists ``poster_id`` signed with ``key`` name; empty without one."""
        if key is None:
            return frozenset()
        cached = self._lists_cache.get((poster_id, key))
        if cached is not None:
            return cached
        lists, after = [], ""
        try:
            # R17-N10: the server pages the lists; "next" is "" after the last page.
            for _ in range(key_vouchers.MAX_PAGES):
                query = f"?after={after}" if after else ""
                response = self._request(
                    "GET", f"/api/users/{poster_id}/key-vouchers{query}", auth=True
                ) or {}
                lists.extend(response.get("lists") or [])
                after = response.get("next") or ""
                if not after:
                    break
        except RuntimeError as exc:  # a server from before #443: no list
            logger.warning("No key vouchers of %s: %s", poster_id, exc)
            lists = []
        cached = key_vouchers.vouched(poster_id, key, lists)
        self._lists_cache[(poster_id, key)] = cached
        return cached

    def _vouched(self, user_id: str) -> frozenset:
        """What a retired key of ``user_id`` still vouches for: what the lists
        of the account's current key, of this account's key or of a current
        admin of the verified team log name, and the versions this device holds."""
        cached = self._vouched_cache.get(user_id)
        if cached is not None:
            return cached
        signer_key = self._voucher_keys.get(user_id)
        state = self.team_state()
        out = set()
        for poster, key in voucher_posters(
            user_id, signer_key.hex() if signer_key is not None else None,
            self._user_id, bytes(self._keypair.signing_pk).hex(),
            teamlog.core_argument(state) if state is not None else {},
            state is not None and bool(self.team_log_trusted(state)),
        ):
            out |= self._lists_of(poster, bytes.fromhex(key))
        out |= self._held()
        cached = frozenset(out)
        self._vouched_cache[user_id] = cached
        return cached

    def _reset_vouchers(self) -> None:
        """Before a pull or full resync: lists and held versions are read again."""
        self._lists_cache: dict[tuple[str, bytes], frozenset] = {}
        self._vouched_cache: dict[str, frozenset] = {}
        self._held_cache: Optional[frozenset] = None
        # Objects a retired key signed that no list names: id -> signer.
        self._unvouched: dict[str, str] = {}
        # R17-N1: of those, the ones whose held copy has other signed fields.
        self._equivocated: set[str] = set()
        # What verified since the last pull or resync, kept in held_signed
        # once applied: id -> (object, signer, key).
        self._verified_entries: dict[str, tuple[dict, str, bytes]] = {}

    def _unless_retired_signed(self, folders: list[str]) -> list[str]:
        """R17-N1: the folders to fold (fold_unlogged_folder_keys), without any
        whose held copy, or a held copy below it, came signed by a retired key.

        A leaked key that "moved" a private folder under a team folder would
        otherwise have had its content resealed to the team. What its key seals
        stays refused there, and named.
        """
        tainted: set[str] = set()  # those folders and every folder above them
        for row in self._db.fetchall(
            "SELECT h.object_id FROM held_signed h JOIN nodes n "
            "ON n.id = h.object_id AND n.version = h.version WHERE h.retired = 1"
        ):
            node = row["object_id"]
            while node is not None and node not in tainted:
                tainted.add(node)
                up = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (node,))
                node = up["parent_id"] if up is not None else None
        for folder in folders:
            if folder in tainted:
                logger.warning(
                    "Folder %s below a team folder came signed by a retired key: "
                    "not resealed to its parent's key", folder,
                )
        return [folder for folder in folders if folder not in tainted]

    def _rejected(self, obj: dict, generic: str = "invalid or unverifiable signature") -> str:
        """Why a pulled object did not verify, for the error."""
        if obj.get("id") in self._equivocated:
            return (
                f"{generic}: equivocation - the server serves version {obj.get('version')} "
                "signed by a retired key with other signed fields than the copy this "
                "device holds"
            )
        signer = self._unvouched.get(obj.get("id"))
        if signer is None:
            return generic
        return (
            f"{generic}: a retired key of {signer} signed it and no "
            f"voucher list names it; it verifies once {signer}, a team admin or another "
            "device of this account that holds it has synced"
        )

    def _signed_by(self, obj: dict, signing_pk: bytes) -> bool:
        """Whether ``signing_pk`` signed this served object's canonical fields."""
        signature = obj.get("signature") or obj.get("client_signature")
        if not isinstance(signature, str) or not isinstance(obj.get("payload_hash"), str):
            return False
        try:
            canonical = self._build_signature_payload(
                id=obj["id"], object_type=obj["object_type"], parent_ref=obj.get("parent_ref"),
                target_user_id=obj.get("target_user_id"), is_deleted=obj.get("is_deleted", 0),
                version=obj.get("version", 1), payload_hash=obj["payload_hash"],
            )
            VerifyKey(bytes(signing_pk)).verify(canonical, bytes.fromhex(signature))
        except (BadSignatureError, ValueError, KeyError, TypeError):
            return False
        return True

    def _signed_objects(self) -> Iterator[dict]:
        """The live versions this account signed (no payloads), by id."""
        after = ""
        while True:
            page = self._request("GET", f"/api/users/me/signed-objects?after={after}", auth=True) or {}
            objects = [obj for obj in page.get("objects") or [] if isinstance(obj, dict)]
            yield from objects
            last = objects[-1].get("id") if objects else None
            if not page.get("more") or not isinstance(last, str) or last <= after:
                return
            after = last

    def _signed_lists(self, entries: list) -> list[dict]:
        signing_key = self._keypair.to_nacl_signing_key()
        return [
            key_vouchers.sign_vouchers(self._user_id, signing_key, entries[start:start + VOUCHERS_PER_LIST])
            for start in range(0, len(entries), VOUCHERS_PER_LIST)
        ]

    def _rotation_vouchers(self) -> list[dict]:
        """Lists for this device's identity rotation, signed by the new key:
        every live object the old key signed, and every one a list of the old
        key named that a retired key signed."""
        ring = self._get_signing_pks(self._user_id)
        old = self._rotation_authorizer
        if old is None:
            if self._keypair.signing_pk in ring:
                # The rotation landed and its reply was lost (SM43): its lists
                # went with it; the server answers that it needs new keys.
                return []
            raise RuntimeError("The key this device's identity rotation retires is not known yet")
        vouched = self._vouched(self._user_id)
        retired = self._retired_keys.get(self._user_id, frozenset())
        # What this device holds now: the push since the last pull changed it
        # (an envelope withdrawn, a copy the server took).
        self._held_cache = None
        local = self._held_locally()
        entries = []
        for obj in self._signed_objects():
            # R17-N1: an entry names the message the key signed, and only a
            # version this device holds is carried forward: not what the
            # server lists (a version forged before the rotation went on
            # under the new key), nor one the held copy contradicts.
            for pk in (old, *retired):
                entry = key_vouchers.object_entry(obj, self._user_id, pk)
                if entry is None or not self._signed_by(obj, pk):
                    continue
                held = self._held_digests(entry[0], entry[1])
                if held and entry[2] not in held:
                    continue
                if entry in vouched or (pk == old and (held or local.get(obj["id"]) == _local_key(obj))):
                    entries.append(entry)
                    break
        return self._signed_lists(entries)

    def _held_locally(self) -> dict[str, tuple]:
        """A copy held from before held_signed, as _local_key reads a served
        one: every signed field (capability review 677: version, payload and
        a folder's or entry's parent alone let a re-signed DEK, tombstone or
        retyped object of a held version through)."""
        types = {
            row["id"]: row["t"] for row in self._db.fetchall(
                "SELECT id, 'node' AS t FROM nodes UNION ALL SELECT id, 'entry' FROM entries "
                "UNION ALL SELECT id, 'dek' FROM deks UNION ALL SELECT id, 'dek_archive' FROM dek_archive "
                "UNION ALL SELECT id, 'envelope' FROM access_envelopes UNION ALL SELECT id, 'audit' FROM audit_log"
            )
        }
        targets = {row["id"]: row["user_id"] for row in self._db.fetchall("SELECT id, user_id FROM access_envelopes")}
        detached = self._db.get_meta_json(DETACHED_DEKS_META) or {}
        roots = set(personal_root_ids(self._db, self._dek_mgr))
        dek_parents = {
            row["id"]: dek_parent_ref(self._db, row, detached, roots)
            for row in self._db.fetchall("SELECT id, node_id, scope FROM deks")
        }
        return {
            obj_id: (
                types.get(obj_id), dek_parents.get(obj_id, parent), targets.get(obj_id),
                int(bool(is_deleted)), version, hashlib.sha256(payload).hexdigest(),
            )
            for obj_id, version, payload, parent, is_deleted, *_typed in self._local_objects()
        }
