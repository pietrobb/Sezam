"""DEK management — KEK/DEK key hierarchy.

Spec 2.3:
  Master Password → Argon2id → Root KEK (256-bit)
    ├── Root DEK (scope='root')  — encrypts root node and top-level nodes
    ├── Folder DEK "servers"     — encrypts entries in servers/
    ├── Audit DEK (scope='audit')— encrypts audit log details
    └── ...

Rules:
- Root KEK unlocks individual DEKs. Never encrypts data directly.
- DEK granularity: per-folder.
- Tier 2 entries have separate DEK (scope='tier2').
- Audit DEK versioned independently from master password lifecycle.
- deks.encrypted_dek is ALWAYS KEK-wrapped (even in multi-user).
- access_envelopes are ADDITIONAL access paths for colleagues.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Callable, Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import (
    decrypt_dek_wrap,
    encrypt_dek_wrap,
)
from ..models import new_ulid, ulid_to_bytes
from . import sync_core
from .db import VaultChangedElsewhere, VaultDB


DEK_SIZE = 32  # 256-bit


def _archive_digests(new_dek_id: str, new_dek: bytes, user_id: str) -> dict:
    """The two removal tags' BLAKE2b digests under the new DEK; the core
    (core/src/rekey_archive.rs) builds what is hashed and encodes the result."""
    messages = sync_core.call("removal_archive_messages", new_dek_id=new_dek_id, user_id=user_id)
    return {
        name: hashlib.blake2b(bytes.fromhex(messages[name]), digest_size=16, key=bytes(new_dek)).hexdigest()
        for name in ("mark", "member")
    }


def removal_archive_id(new_dek_id: str, new_dek: bytes, removed_user_id: str) -> str:
    """Archive id of a re-key that removed ``removed_user_id`` (capability
    review run 140).

    The 16 random characters of the ULID carry two tags keyed by the new DEK:
    'a removal re-key' and 'it removed this member'. The id is the archive's
    AEAD associated data under the new DEK, which neither the server nor the
    removed member holds, so they can neither forge nor strip it, and an
    archive without the tag hides the successor too. Web and mobile read the
    id as an opaque ULID.
    """
    return sync_core.call(
        "removal_archive_id", prefix=new_ulid()[:10], **_archive_digests(new_dek_id, new_dek, removed_user_id)
    )


def archive_removed(archive_id: str, new_dek_id: str, new_dek: bytes, user_id: str) -> Optional[bool]:
    """Whether the re-key behind ``archive_id`` removed ``user_id``; None when
    the archive carries no removal tag (older or other re-keys)."""
    return sync_core.call(
        "removal_archive_check", archive_id=archive_id, **_archive_digests(new_dek_id, new_dek, user_id)
    )


def generate_dek() -> bytearray:
    """Generate a random 256-bit DEK."""
    return bytearray(os.urandom(DEK_SIZE))


class KeyChangedElsewhere(VaultChangedElsewhere):
    """Another process changed the vault's KEK after this one unlocked."""


class TeamKeyRefused(CryptoError, RuntimeError):
    """A stored key no longer has authority in the trusted team log."""


class KeyUnavailable(KeyError):
    """Plan WP6 (d11-saq1): nothing on this device opens ``key`` - no row of
    it, no envelope or archive that opens it, nothing kept in key_store - and
    it is still a key some device holds: a named wait, not a crash.

    ``holders`` comes from the confirmed team log (key_wait.holders_of): who
    may hold the key by the log, not who received it - its author first
    while active, then the active members the log lets hold it; empty when
    the log does not name the key. Where the key opens only through its
    successor's archive (a superseded team key), ``key`` is the successor
    this device lacks, which is the key it waits for. A KeyError, so every
    caller that took a missing key before still does."""

    def __init__(self, key: str, team=None):
        super().__init__(f"DEK not found: {key}")
        self.key = key
        self._team = team

    @property
    def holders(self) -> tuple[str, ...]:
        from .key_wait import holders_of

        return holders_of(self._team, self.key)


class DEKManager:
    """Manages the KEK/DEK hierarchy."""

    def __init__(self, db: VaultDB, kek: bytearray, identity: Optional[Callable] = None):
        """Initialize with an unlocked KEK.

        Args:
            db: Open vault database.
            kek: 32-byte Key Encryption Key (from Argon2id).
        """
        self._db = db
        self._kek = kek
        self._identity = identity
        # Cache of unlocked DEKs: dek_id → bytearray
        self._dek_cache: dict[str, bytearray] = {}
        self._box_keys: set[str] = set()
        # R1: how each key last opened ('kek', 'envelope', 'archive'; absent:
        # the key_store opened it), what key_store.keep records as its source.
        self._opened: dict[str, str] = {}
        # We use a synthetic "KEK dek_id" for AAD when wrapping DEKs with KEK.
        # This is stored in vault_meta as "kek_dek_id".
        self._kek_dek_id: Optional[str] = db.get_meta("kek_dek_id")

    def _wrapping_kek_id(self) -> str:
        """``kek_dek_id`` for a new KEK wrap, if the vault still has this KEK.

        Review d615826 H4: the GUI or 'mcp-serve' stayed unlocked with its KEK
        while another process changed the password and re-wrapped every DEK.
        A DEK it then wrapped under its old KEK opened with neither password.
        """
        stored = self._db.get_meta("kek_dek_id")
        if self._kek_dek_id is not None and stored is not None and stored != self._kek_dek_id:
            raise KeyChangedElsewhere(
                "The master password was changed in another Sezam program; "
                "lock the vault and unlock it again with the new password."
            )
        self._db.require_generation()
        return self.kek_dek_id

    def require_current_kek(self) -> None:
        """KeyChangedElsewhere when another process changed the vault's KEK."""
        self._wrapping_kek_id()

    @property
    def kek_dek_id(self) -> str:
        """ULID used as dek_id in AAD when wrapping DEKs with KEK."""
        if self._kek_dek_id is None:
            val = self._db.get_meta("kek_dek_id")
            if val is None:
                val = new_ulid()
                self._db.set_meta("kek_dek_id", val)
            self._kek_dek_id = val
        return self._kek_dek_id

    def create_dek(
        self,
        scope: str,
        node_id: Optional[str] = None,
    ) -> tuple[str, bytearray]:
        """Create a new DEK, wrap it with KEK, store in DB.

        Returns (dek_id, raw_dek).
        """
        dek_id = new_ulid()
        raw_dek = generate_dek()

        # Review 7c10379 (R7-H): checked and inserted as two autocommit
        # statements, a password change committed in between missed this DEK
        # and a tier-2 entry made then opened with neither password. The
        # write lock is held from the check to the insert.
        with self._db.transaction(immediate=True):
            kek_dek_id = self._wrapping_kek_id()
            encrypted_dek = encrypt_dek_wrap(
                dek_to_wrap=raw_dek,
                wrapping_key=self._kek,
                wrapping_key_id=ulid_to_bytes(kek_dek_id),
                dek_archive_id=ulid_to_bytes(dek_id),
            )
            self._db.execute(
                "INSERT INTO deks (id, node_id, scope, encrypted_dek, version) "
                "VALUES (?, ?, ?, ?, 1)",
                (dek_id, node_id, scope, encrypted_dek),
            )
            # R1: a key made here is kept with its row (an abandoned re-key
            # or a full resync prunes the row, never the key).
            from . import key_store

            key_store.keep(self, dek_id, raw_dek, "created")

        self._dek_cache[dek_id] = raw_dek
        self._opened[dek_id] = "created"
        return dek_id, raw_dek

    def _team_key_state(self, dek_id: str):
        from .. import teamlog
        from .team_log_local import (
            CONFIRMED_GENESIS_META, GENESIS_META, TeamLogMismatch, local_team_state, log_trusted, team_key_ids,
        )

        if dek_id not in team_key_ids(self._db):
            return None  # INV-7: a personal key never waits for the team log
        try:
            team = local_team_state(self._db)
        except TeamLogMismatch as exc:
            raise TeamKeyRefused(str(exc)) from exc
        observed = self._db.get_meta(GENESIS_META)
        confirmed = self._db.get_meta(CONFIRMED_GENESIS_META)
        if observed and (team is None or team.genesis_hash != observed):
            raise CryptoError("The pinned team log is missing or differs")
        if team is None or dek_id not in team.dek_index:
            return None
        user_id, keys = self._identity() if self._identity else (None, None)
        if keys is None or (confirmed and confirmed != team.genesis_hash):
            raise CryptoError("The team key has no trusted identity")
        trusted = log_trusted(self._db, user_id, keys, team)
        if not trusted:
            previous = self._unpushed_rotation_keypair(user_id)
            if previous is not None:
                try:
                    trusted = log_trusted(self._db, user_id, previous, team)
                finally:
                    previous.zeroize()
        if not trusted:
            raise TeamKeyRefused("The team log's founder is not confirmed on this device")
        # A key the log replaced opens while the log lets this account hold
        # the folder's current one (unlock_dek).
        if not teamlog.may_hold_key(team, user_id, dek_id) and not sync_core.call(
                "may_open_superseded", team=sync_core.team_input(team, user_id, [dek_id]), key=dek_id):
            raise TeamKeyRefused("The confirmed team log does not permit this key")
        return team

    def _open_team_envelope(self, dek_id: str, team) -> bytearray:
        user_id, keys = self._identity()
        # Seed test_a_full_resync_does_not_reseal_a_member_queued_for_removal:
        # until this device's rotation is on the server, its own envelopes to
        # the new key (the rotation's reissue) are judged as to the key the
        # log names; only the new private key opens a box from and to it.
        logged = team.members.get(user_id)
        own_logged_pk = (
            logged.encryption_pk if logged is not None and self._rotation_unpushed()
            and logged.encryption_pk != bytes(keys.encryption_pk).hex() else None
        )
        try:
            return self._open_team_envelope_with(dek_id, team, user_id, keys, own_logged_pk)
        except CryptoError:
            previous = self._unpushed_rotation_keypair(user_id)
            if previous is None:
                raise
        # R15 #441 (stateful run): until this device's identity rotation is
        # on the server the log still names the old key, and an envelope
        # another member sealed to it (the former admin's, after a handover
        # and back) opens only with the old private key.
        try:
            return self._open_team_envelope_with(dek_id, team, user_id, previous)
        finally:
            previous.zeroize()

    def _rotation_unpushed(self) -> bool:
        from . import pending_states

        journal = pending_states.key_change_journal(self._db)
        return "identity" in journal and int(journal.get("epoch", -1)) > pending_states.last_pushed_key_epoch(self._db)

    def _unpushed_rotation_keypair(self, user_id: str):
        from ..crypto.keys import KeyPair
        from . import pending_states
        from .key_rotation import open_old_keypair

        if not self._rotation_unpushed():
            return None
        private = open_old_keypair(pending_states.key_change_journal(self._db), self._kek, user_id)
        if private is None:
            return None
        try:
            return KeyPair.from_private_only(private)
        finally:
            private[:] = bytes(len(private))

    def _open_team_envelope_with(
        self, dek_id: str, team, user_id: str, keys, own_logged_pk: Optional[str] = None,
    ) -> bytearray:
        from .. import teamlog
        from ..crypto.envelope_crypto import open_envelope
        from . import pending_states

        envelopes = [dict(row) for row in self._db.fetchall(
            "SELECT * FROM access_envelopes WHERE dek_id = ? AND user_id = ? "
            "AND id NOT IN (SELECT envelope_id FROM withdrawn_envelopes)", (dek_id, user_id)
        )]
        # R16-Z SM4 (deep stateful run): this device's own re-key batch
        # withdrew the old key's envelopes here, its own too, before the
        # server took the batch. Until it does, that envelope is still this
        # account's authority to the key: another process (or this one after
        # a restart) rebasing the refused batch must open the old key, and
        # held only through the envelope it never could. Same checks below.
        withdrawn = {row["envelope_id"] for row in self._db.fetchall(
            "SELECT envelope_id FROM withdrawn_envelopes")}
        envelopes += [
            {**item, "encrypted_dek": bytes.fromhex(item["encrypted_dek"])}
            for item in pending_states.rekey_batch(self._db).get("envelope_tombstones") or []
            if item.get("dek_id") == dek_id and item.get("user_id") == user_id
            and item.get("created_by") in team.members and item["id"] not in withdrawn
        ]
        # Stateful seed (second admin, p503_sa3 failure 1): sealed here when
        # this device took over another device's identity rotation, for a key
        # it held only by an envelope to the identity it gave up (never sent).
        from .rekey_abandon import OWN_LOCAL_ENVELOPES_META
        envelopes += [
            {**item, "encrypted_dek": bytes.fromhex(item["encrypted_dek"])}
            for item in self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
            if item.get("dek_id") == dek_id and item.get("user_id") == user_id
            and item.get("created_by") in team.members
        ]
        # _team_key_state let a key the log replaced through only by
        # may_open_superseded; its envelope is judged as that key's.
        superseded = not teamlog.may_hold_key(team, user_id, dek_id)
        own_pk = bytes(keys.encryption_pk).hex()
        for env in envelopes:
            own_reissue = own_logged_pk is not None and env["created_by"] == user_id
            target_pk = own_logged_pk if own_reissue else own_pk
            if superseded:
                valid = teamlog.superseded_envelope_valid(team, env["created_by"], user_id, dek_id, target_pk)
            else:
                valid = teamlog.envelope_valid(
                    team, env["created_by"], user_id, dek_id, env["access_level"], target_pk)
            if not valid:
                continue
            sender_pk = own_pk if own_reissue else team.members[env["created_by"]].encryption_pk
            try:
                receipt = None if own_reissue else self._db.get_meta_json("team_envelope_receipt:" + env["id"])
                if receipt is not None:
                    from .team_log_local import received_envelope_sender
                    sender_pk = received_envelope_sender(self._db, env, receipt)
                raw = open_envelope(env["encrypted_dek"], keys.encryption_sk, bytes.fromhex(sender_pk))
            except (CryptoError, ValueError):
                continue
            if len(raw) == DEK_SIZE:
                return raw
            raw[:] = bytes(len(raw))
        raise CryptoError("No authorized team envelope opens this key")

    def unlock_dek(self, dek_id: str) -> bytearray:
        """Unlock through KEK or a trusted team envelope; recheck cached authority.

        A team folder's earlier key opens too while the log lets this account
        hold the folder's current one (sync core may_open_superseded): what
        was sealed under it before the re-key is read and sealed again under
        the current key. Whether a live copy under it is valid is decided
        when it is accepted (teamlog.item_refusal: old key generation, on
        every pull and on the server's push), not here; design §4.3.3: an old
        key reads history. Review e443cbc R15 (goal #429): opened only to seal
        again, an admin device whose log a push, a revocation check or a
        paginated pull moved past a re-key could not read the copies it held
        until their re-sealed versions came, nor ever its trash and earlier
        versions there (no restore).
        """
        try:
            team = self._team_key_state(dek_id)
            if dek_id in self._dek_cache and dek_id in self._box_keys:
                if team is None:
                    raise CryptoError("The team envelope has no verified log")
                try:
                    opened = self._open_team_envelope(dek_id, team)
                except CryptoError:
                    # R18-H3: a re-key since withdrew it; the key opens only as
                    # any other one now does (its archive, _open_through_archive).
                    self._forget_cached(dek_id)
                else:
                    try:
                        if not hmac.compare_digest(opened, self._dek_cache[dek_id]):
                            raise CryptoError("The team envelope changed its key")
                    finally:
                        opened[:] = bytes(len(opened))
        except Exception:
            # R17-L: only this key; every unlock checks its own key's authority.
            self._forget_cached(dek_id)
            raise
        if dek_id in self._dek_cache:
            return self._dek_cache[dek_id]

        row = self._db.fetchone(
            "SELECT encrypted_dek, version FROM deks WHERE id = ?", (dek_id,)
        )
        if row is None:
            return self._kept(dek_id, team, KeyUnavailable(dek_id, team))

        version = row["version"] if row["version"] else 1
        source = "kek"
        try:
            raw_dek = decrypt_dek_wrap(
                envelope_blob=row["encrypted_dek"],
                wrapping_key=self._kek,
                dek_archive_id=ulid_to_bytes(dek_id),
                version=version,
            )
        except CryptoError as exc:
            # Stateful test SM79: a DEK made by the process that changed the
            # password is under the new KEK; this one failed with a bare
            # "Decryption failed" instead of saying to unlock again.
            self._wrapping_kek_id()
            if team is None or self._identity is None:
                return self._kept(dek_id, team, exc)
            try:
                raw_dek = self._open_team_envelope(dek_id, team)
            except CryptoError:
                try:
                    raw_dek = self._open_through_archive(dek_id, team)
                except (KeyError, CryptoError) as missing:
                    return self._kept(dek_id, team, missing)
                self._opened[dek_id] = "archive"
                return raw_dek
            self._box_keys.add(dek_id)
            source = "envelope"

        self._dek_cache[dek_id] = raw_dek
        self._opened[dek_id] = source
        return raw_dek

    def _kept(self, dek_id: str, team, missing: Exception) -> bytearray:
        """R1: the key from key_store, after the authority check above passed
        and the mirror (its KEK row, an envelope, an archive) did not open it;
        whether that row may be used is the core's held_key_use against the
        confirmed log. Not cached: each use is decided again."""
        from . import key_store

        raw = key_store.open_held(self, dek_id, team)
        if raw is None:
            raise missing
        self._opened.pop(dek_id, None)
        return raw

    def opened_by(self, dek_id: str) -> Optional[str]:
        """How ``dek_id`` last opened here: 'kek', 'envelope', 'archive',
        'created', or None (from key_store, or not opened)."""
        return self._opened.get(dek_id)

    def _forget_cached(self, dek_id: str) -> None:
        self._opened.pop(dek_id, None)
        raw = self._dek_cache.pop(dek_id, None)
        if raw is not None:
            raw[:] = bytes(len(raw))
        self._box_keys.discard(dek_id)

    def _open_through_archive(self, dek_id: str, team) -> bytearray:
        """A superseded team key opened through the archive its successor wraps.

        Review f474fc4 R18-H3 (deep case 5): an admin's re-key withdraws every
        envelope to the old key, its own too, and a device that had not seen
        the re-key yet then sealed a delete under that old key. The admin read
        its trash only through an envelope it no longer has. The archive the
        re-key left (spec 9.3, the old key wrapped by the new one) opens it:
        the successor is the next key the log names for the folder, this vault
        opens it with the same authority checks, and exactly one key may come
        out. That key must be this one: it opens an archive this key's own
        re-key left, or, when none exists, this is the folder's first key (two
        crossed re-keys of one key leave a successor wrapping another key).
        Not cached: every unlock goes through the successor again.
        """
        folder, _gen = team.dek_index[dek_id]
        keys = [key for key, _author in team.folders.get(folder, [])]
        if dek_id not in keys:
            raise CryptoError("No authorized team envelope opens this key")
        if keys.index(dek_id) + 1 == len(keys):
            return self._open_through_own_archive(dek_id, team)
        successor = keys[keys.index(dek_id) + 1]
        wrapping = self.unlock_dek(successor)
        opened: list[bytearray] = []
        for row in self._db.fetchall(
            "SELECT id, encrypted_dek, version FROM dek_archive WHERE replaced_by = ?", (successor,)
        ):
            try:
                raw = decrypt_dek_wrap(
                    envelope_blob=row["encrypted_dek"],
                    wrapping_key=wrapping,
                    dek_archive_id=ulid_to_bytes(row["id"]),
                    version=row["version"] or 1,
                )
            except (CryptoError, ValueError):
                continue
            if len(raw) == DEK_SIZE and not any(hmac.compare_digest(raw, other) for other in opened):
                opened.append(raw)
        if len(opened) == 1 and self._is_key(dek_id, opened[0], first=keys.index(dek_id) == 0):
            return opened[0]
        for raw in opened:
            raw[:] = bytes(len(raw))
        raise CryptoError("No authorized team envelope opens this key")

    def _open_through_own_archive(self, dek_id: str, team) -> bytearray:
        """The key the log here names current, opened through the archive this
        account's own re-key left under a key the log here does not name yet.

        R19 #523 (second_admin default run): another admin's re-key gave the
        account a folder key only by envelope; the account's re-key withdrew
        that envelope and left the old key in an archive under its new key.
        The server then lost its team log and took back a copy without the
        re-key's record. A device of the account that came later (or took the
        account keys over and resynced) never had the envelope: the log names
        the old key current, and nothing opened it until the re-keying device
        put the record back. The new key is the account's own (its KEK opens
        it, nobody else made it); the authority to hold ``dek_id`` was checked
        by _team_key_state. Exactly one key may come out, and it must open an
        archive ``dek_id``'s own re-key left (no first-key exception here).
        R12 seed 120506 (@72): a pull labels a key naming a team folder that
        the log here lacks 'tier2' (_bind_team_folder_dek), so the re-key's
        own successor is looked for under that label too.
        """
        team_keys = set(team.dek_index)
        opened: list[bytearray] = []
        for row in self._db.fetchall(
            "SELECT d.id, d.encrypted_dek, d.version FROM deks d WHERE d.scope IN ('folder', 'tier2') "
            "AND EXISTS (SELECT 1 FROM dek_archive a WHERE a.replaced_by = d.id)"
        ):
            if row["id"] in team_keys:
                continue
            try:
                own = decrypt_dek_wrap(
                    envelope_blob=row["encrypted_dek"],
                    wrapping_key=self._kek,
                    dek_archive_id=ulid_to_bytes(row["id"]),
                    version=row["version"] or 1,
                )
            except (CryptoError, ValueError):
                continue
            try:
                for archive in self._db.fetchall(
                    "SELECT id, encrypted_dek, version FROM dek_archive WHERE replaced_by = ?", (row["id"],)
                ):
                    try:
                        raw = decrypt_dek_wrap(
                            envelope_blob=archive["encrypted_dek"],
                            wrapping_key=own,
                            dek_archive_id=ulid_to_bytes(archive["id"]),
                            version=archive["version"] or 1,
                        )
                    except (CryptoError, ValueError):
                        continue
                    if len(raw) == DEK_SIZE and self._is_key(dek_id, raw, first=False) \
                            and not any(hmac.compare_digest(raw, other) for other in opened):
                        opened.append(raw)
                    else:
                        raw[:] = bytes(len(raw))
            finally:
                own[:] = bytes(len(own))
        if len(opened) == 1:
            return opened[0]
        for raw in opened:
            raw[:] = bytes(len(raw))
        raise CryptoError("No authorized team envelope opens this key")

    def open_replaced_by_own(self, new_dek_id: str) -> bytearray:
        """The key this device's own re-key replaced with ``new_dek_id``, from
        the archive it left under that key (spec 9.3), which this KEK opens.

        Manual stateful-deep 46992891479 (SecondAdminMachine@68): dropping a
        re-key seals its copies back on the folder's old key. Meanwhile another
        admin's re-key the device never pulled replaced that key in the log
        here, so unlock_dek looked for the other admin's key: the drop failed
        on every try, and with it the full resync it was needed for."""
        row = self._db.fetchone("SELECT encrypted_dek, version FROM deks WHERE id = ?", (new_dek_id,))
        if row is None:
            raise KeyError(f"DEK not found: {new_dek_id}")
        new = decrypt_dek_wrap(
            envelope_blob=row["encrypted_dek"], wrapping_key=self._kek,
            dek_archive_id=ulid_to_bytes(new_dek_id), version=row["version"] or 1,
        )
        try:
            opened = []
            for archive in self._db.fetchall(
                "SELECT id, encrypted_dek, version FROM dek_archive WHERE replaced_by = ?", (new_dek_id,)
            ):
                try:
                    opened.append(decrypt_dek_wrap(
                        envelope_blob=archive["encrypted_dek"], wrapping_key=new,
                        dek_archive_id=ulid_to_bytes(archive["id"]), version=archive["version"] or 1,
                    ))
                except (CryptoError, ValueError):
                    continue
        finally:
            new[:] = bytes(len(new))
        if len(opened) == 1 and len(opened[0]) == DEK_SIZE:
            return opened[0]
        for raw in opened:
            raw[:] = bytes(len(raw))
        raise CryptoError("No archive of this device's re-key opens the key it replaced")

    def _is_key(self, dek_id: str, raw: bytearray, first: bool) -> bool:
        own_archives = self._db.fetchall(
            "SELECT id, encrypted_dek, version FROM dek_archive WHERE replaced_by = ?", (dek_id,)
        )
        if not own_archives:
            return first
        for row in own_archives:
            try:
                older = decrypt_dek_wrap(
                    envelope_blob=row["encrypted_dek"],
                    wrapping_key=raw,
                    dek_archive_id=ulid_to_bytes(row["id"]),
                    version=row["version"] or 1,
                )
            except (CryptoError, ValueError):
                continue
            older[:] = bytes(len(older))
            return True
        return False

    def opened_by_envelope(self, dek_id: str) -> bool:
        """``dek_id`` was opened through a team envelope, not this KEK."""
        return dek_id in self._box_keys

    def can_unwrap(self, dek_id: str, encrypted_dek: bytes, version: int) -> bool:
        """True when this user's KEK opens the wrap (i.e. the DEK is ours)."""
        try:
            raw = decrypt_dek_wrap(
                envelope_blob=encrypted_dek,
                wrapping_key=self._kek,
                dek_archive_id=ulid_to_bytes(dek_id),
                version=version or 1,
            )
        except (CryptoError, ValueError):
            return False
        for i in range(len(raw)):
            raw[i] = 0
        return True

    def rewrap_from(
        self, dek_id: str, encrypted_dek: bytes, version: int, old_kek: bytes
    ) -> Optional[bytes]:
        """The wrap under ``old_kek`` re-wrapped under the current KEK at
        ``version + 1``, or None when ``old_kek`` does not open it."""
        try:
            raw = decrypt_dek_wrap(
                envelope_blob=encrypted_dek,
                wrapping_key=old_kek,
                dek_archive_id=ulid_to_bytes(dek_id),
                version=version or 1,
            )
        except (CryptoError, ValueError):
            return None
        try:
            return encrypt_dek_wrap(
                dek_to_wrap=raw,
                wrapping_key=self._kek,
                wrapping_key_id=ulid_to_bytes(self._wrapping_kek_id()),
                dek_archive_id=ulid_to_bytes(dek_id),
                version=(version or 1) + 1,
            )
        finally:
            raw[:] = b"\x00" * len(raw)

    def classify_legacy_foreign_deks(self, store: bool = True) -> None:
        """Upgrade old sync databases that predate explicit foreign-DEK metadata.
        ``store`` False (an unlock that writes nothing, R11-P0-5): kept in memory."""
        if self._db.get_meta("foreign_dek_ids") is not None:
            return

        foreign_dek_ids = set()
        rows = self._db.fetchall("SELECT id, node_id, scope, encrypted_dek, version FROM deks")
        for row in rows:
            if row["scope"] != "folder" or row["node_id"] is not None:
                continue
            if not self.can_unwrap(row["id"], row["encrypted_dek"], row["version"]):
                foreign_dek_ids.add(row["id"])
        if store:
            self._db.set_meta_json("foreign_dek_ids", sorted(foreign_dek_ids))
        else:
            self._unstored_foreign_dek_ids = foreign_dek_ids

    def unlock_all_deks(self) -> None:
        """Unlock every locally owned DEK; foreign personal wraps stay opaque."""
        from .team_log_local import team_key_ids

        stored = self._db.get_meta_json("foreign_dek_ids")
        foreign_dek_ids = set(stored if stored is not None else getattr(self, "_unstored_foreign_dek_ids", ()))
        team_keys = team_key_ids(self._db)
        rows = self._db.fetchall("SELECT id FROM deks")
        for row in rows:
            if row["id"] not in foreign_dek_ids:
                try:
                    self.unlock_dek(row["id"])
                except CryptoError:
                    if row["id"] not in team_keys:
                        raise  # A refused team key must not lock personal data.

    def get_dek_for_node(self, node_id: str) -> tuple[str, bytearray]:
        """Get the DEK for a given node. Returns (dek_id, raw_dek)."""
        row = self._db.fetchone(
            "SELECT dek_id FROM nodes WHERE id = ?", (node_id,)
        )
        if row is None:
            raise KeyError(f"Node not found: {node_id}")
        dek_id = row["dek_id"]
        return dek_id, self.unlock_dek(dek_id)

    def get_dek_for_entry(self, entry_id: str) -> tuple[str, bytearray]:
        """Get the DEK for a given entry. If entry.dek_id is NULL, inherits from node."""
        row = self._db.fetchone(
            "SELECT dek_id, node_id FROM entries WHERE id = ?", (entry_id,)
        )
        if row is None:
            raise KeyError(f"Entry not found: {entry_id}")
        dek_id = row["dek_id"]
        if dek_id is None:
            # Inherit from parent node
            return self.get_dek_for_node(row["node_id"])
        return dek_id, self.unlock_dek(dek_id)

    def get_root_dek(self) -> tuple[str, bytearray]:
        """Get the root DEK (scope='root')."""
        row = self._db.fetchone(
            "SELECT id FROM deks WHERE scope = 'root'"
        )
        if row is None:
            raise KeyError("Root DEK not found")
        return row["id"], self.unlock_dek(row["id"])

    def get_audit_dek(self) -> tuple[str, bytearray]:
        """Get the audit DEK (scope='audit')."""
        row = self._db.fetchone(
            "SELECT id FROM deks WHERE scope = 'audit'"
        )
        if row is None:
            raise KeyError("Audit DEK not found")
        return row["id"], self.unlock_dek(row["id"])

    def rekey_folder(
        self, old_dek_id: str, node_id: str, removed_user_id: Optional[str] = None
    ) -> tuple[str, bytearray]:
        """Generate new DEK for a folder, archive old one.

        Used during access revocation (spec 9.3).
        Returns (new_dek_id, new_raw_dek).
        """
        old_raw_dek = self.unlock_dek(old_dek_id)
        new_dek_id, new_raw_dek = self.create_dek("folder", node_id)

        # Archive old DEK wrapped by new DEK (chain wrapping)
        archive_id = (
            removal_archive_id(new_dek_id, new_raw_dek, removed_user_id)
            if removed_user_id else new_ulid()
        )
        encrypted_old = encrypt_dek_wrap(
            dek_to_wrap=old_raw_dek,
            wrapping_key=new_raw_dek,
            wrapping_key_id=ulid_to_bytes(new_dek_id),
            dek_archive_id=ulid_to_bytes(archive_id),
        )

        now_ms = int(time.time() * 1000)
        self._db.execute(
            "INSERT INTO dek_archive (id, replaced_by, encrypted_dek, archived_at, version) "
            "VALUES (?, ?, ?, ?, 1)",
            (archive_id, new_dek_id, encrypted_old, now_ms),
        )

        # Update deks table: point node to new DEK
        self._db.execute(
            "UPDATE deks SET node_id = NULL WHERE id = ?", (old_dek_id,)
        )

        return new_dek_id, new_raw_dek

    def successor_of(self, dek_id: str) -> Optional[str]:
        """The DEK a re-key replaced ``dek_id`` with, or None.

        An archive row names only the new DEK; it is the one whose archive
        opens to ``dek_id``'s key."""
        link = self.successor_link(dek_id)
        return link[0] if link else None

    def successor_link(
        self, dek_id: str, _seen: frozenset = frozenset()
    ) -> Optional[tuple[str, str]]:
        """``(successor DEK id, archive id)`` of the re-key that replaced ``dek_id``.

        Review a159e97 (state machine): two devices of one account re-keyed
        the same folder, so two archives wrap its old key. The first row in
        table order won, and that is pull order: devices picked different
        successors, and a grant made again on the dead one cut the member
        off. The successor whose chain reaches a key a folder uses now wins,
        then the lowest id.
        """
        links = self._successor_links(dek_id)
        if len(links) <= 1:
            return links[0] if links else None
        seen = _seen | {dek_id}

        def reaches_current(candidate: str) -> bool:
            path = set(seen)
            while candidate not in path:
                row = self._db.fetchone("SELECT node_id FROM deks WHERE id = ?", (candidate,))
                if row is not None and row["node_id"]:
                    return True
                path.add(candidate)
                link = self.successor_link(candidate, frozenset(path))
                if link is None:
                    return False
                candidate = link[0]
            return False

        return min(links, key=lambda link: (not reaches_current(link[0]), link[0]))

    def removed_from(self, dek_id: str, user_id: str) -> bool:
        """Whether a re-key of ``dek_id`` this vault can open removed ``user_id``."""
        for successor, archive_id in self._successor_links(dek_id):
            try:
                if archive_removed(archive_id, successor, self.unlock_dek(successor), user_id):
                    return True
            except (KeyError, CryptoError, ValueError):
                continue
        return False

    def _successor_links(self, dek_id: str) -> list[tuple[str, str]]:
        try:
            raw = self.unlock_dek(dek_id)
        except (KeyError, CryptoError, ValueError):
            return []
        links = []
        for row in self._db.fetchall(
            "SELECT id, replaced_by, encrypted_dek, version FROM dek_archive"
        ):
            try:
                old = decrypt_dek_wrap(
                    envelope_blob=row["encrypted_dek"],
                    wrapping_key=self.unlock_dek(row["replaced_by"]),
                    dek_archive_id=ulid_to_bytes(row["id"]),
                    version=row["version"] or 1,
                )
            except (KeyError, CryptoError, ValueError):
                continue
            same = hmac.compare_digest(bytes(old), bytes(raw))
            old[:] = b"\x00" * len(old)
            if same:
                links.append((row["replaced_by"], row["id"]))
        return links

    def rewrap_all_deks(self, new_kek: bytearray, bump_version: bool = True) -> None:
        """Re-wrap all DEKs with a new KEK (change-password, spec 9.1).

        Also updates kek_dek_id. ``bump_version=False`` re-wraps in place for
        a device taking over a rotation another device already pushed: the
        server's newer versions win on the next pull, so this device must not
        publish rival wraps at the same versions.
        """
        self._wrapping_kek_id()  # a stale process would keep only its cached DEKs
        new_kek_dek_id = new_ulid()
        # Ownership is what the current KEK opens, not the foreign list: a
        # stale list entry would leave our DEK under the old KEK for good.
        foreign_dek_ids = set()
        rows = self._db.fetchall("SELECT id, version, encrypted_dek FROM deks")
        for row in rows:
            dek_id = row["id"]
            version = (row["version"] if row["version"] else 1) + int(bump_version)
            try:
                raw_dek = decrypt_dek_wrap(row["encrypted_dek"], self._kek,
                                           ulid_to_bytes(dek_id), row["version"] or 1)
            except (CryptoError, ValueError):
                foreign_dek_ids.add(dek_id)
                continue
            try:
                new_encrypted = encrypt_dek_wrap(
                    dek_to_wrap=raw_dek,
                    wrapping_key=new_kek,
                    wrapping_key_id=ulid_to_bytes(new_kek_dek_id),
                    dek_archive_id=ulid_to_bytes(dek_id),
                    version=version,
                )
            finally:
                raw_dek[:] = bytes(len(raw_dek))
            self._db.execute(
                "UPDATE deks SET encrypted_dek = ?, version = ? WHERE id = ?",
                (new_encrypted, version, dek_id),
            )

        self._db.set_meta_json("foreign_dek_ids", sorted(foreign_dek_ids))
        # D2 (review C10): the kept keys go under the new KEK in the same
        # transaction; the old password opens none of them.
        from . import key_store

        key_store.rewrap(self._db, self._kek, new_kek, self.kek_dek_id, new_kek_dek_id)
        from .ai_access import rewrap_macs

        rewrap_macs(self._db, self._kek, new_kek)
        self._db.set_meta("kek_dek_id", new_kek_dek_id)
        self._kek_dek_id = new_kek_dek_id
        self._kek = new_kek

    def zeroize(self) -> None:
        """Zeroize all cached DEKs and KEK (lock)."""
        for dek in self._dek_cache.values():
            dek[:] = b"\x00" * len(dek)
        self._dek_cache.clear()
        self._opened.clear()
        if self._kek:
            self._kek[:] = b"\x00" * len(self._kek)
