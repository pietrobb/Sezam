"""CRUD operations for vault nodes and entries.

Spec Phase 1a: Full CRUD with lazy unlock, FTS5 search.
"""

from __future__ import annotations

import logging
import json
import sqlite3
import time
from contextlib import ExitStack
from dataclasses import dataclass, replace
from functools import cache
from hmac import compare_digest
from pathlib import Path
from typing import Callable, Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import HEADER_SIZE, TAG_SIZE, BlobKind, decrypt, encrypt, parse_envelope
from ..crypto.padding import pad
from ..crypto.kdf import Argon2Params, derive_kek, derive_kek_and_proof, generate_salt
from ..crypto.keys import KeyPair, generate_keypair
from ..models import (
    EntryData,
    EntryField,
    EntryMeta,
    NodeMeta,
    bytes_to_ulid,
    new_ulid,
    ulid_to_bytes,
)
from . import key_store, oplock, outbox, pending_states, queued_base, sync_core
from .audit import AuditLog
from .db import (
    IdentityChangedElsewhere,
    VaultDB,
    VaultUnfinished,
    set_aside_unfinished,
    unfinished_vault,
)
from .dek import DEKManager, KeyDoesNotOpen
from .key_rotation import (
    ORG_RECOVERY_VERSIONS,
    org_recovery_box_key,
    org_recovery_server_wrap,
    org_recovery_signing_key,
)
from .misplaced import OtherReaders, header_key, moved_to_others, sealed_for_readers_here, take_strays_along
from .own_text import NOT_OPENED, OwnText, for_the_sender, own_text
from .personal_root import (
    fold_personal_tree_keys,
    in_personal_tree,
    is_personal_root,
    moved_subtree_keys,
    personal_root_ids,
    reseal_moved_subtree,
    without_what_waits,
)
from .lost_rekey_record import refuse_if_removed_is_back
from .rekey_net import stays_because
from .reseal_plan import batch_replaced, confirmed_team, replaced_in_log
from .sealed import open_sealed
from .search import SearchIndex
from .snapshots import (
    SnapshotError,
    drop_snapshot_of_other_password,
    drop_snapshots_of_other_passwords,
    reseal_unsent_copies,
    take_snapshot,
)
from .sync_common import (
    queued_for_removal,
    reseal_key_row,
    server_error,
    vouched_access_level,
)
from .sync_writers import REFUSED_COPIES_META, WRITES_AUDITED_META
from .team_log_local import (
    CONFIRMED_GENESIS_META, identity_continuation, import_account_anchor, local_team_state, log_trusted,
    keep_identity_continuation, projected_team_state, publishable_anchor,
    record_account_anchor, team_folder_at_or_above,
)
from .team_log_state import SERVER_WRAP_META
from .sync_limits import (
    MAX_OBJECT_PAYLOAD_BYTES,
    SyncUnitTooLarge,
    estimated_object_bytes,
    payload_too_large,
    require_fits_atomic_unit,
)

logger = logging.getLogger(__name__)
# Review 9 E3: how long an unlock waits for another program's sync (INV-7:
# never long, and never refused for it).
UNLOCK_SYNC_WAIT = 2.0
# Every client refuses a folder or item with this many folders above it, or
# more (core authority.rs MAX_DEPTH).
MAX_FOLDERS_ABOVE = 64

# The snapshot a password change took; removed once the new password opened the vault.
KEY_CHANGE_SNAPSHOT_META = "key_change_snapshot"
# Capability run 273: every password state this device left while the account
# had no anchor (aead pre-anchor format). A later publication carries them all.
PRE_ANCHOR_HISTORY_META = "pre_anchor_history"
PRE_ANCHOR_PASSWORD_REFUSED = (
    "This password opened the account before the team anchor was published; a server "
    "could still give a new device the older keys under it. Choose a password never used before."
)


@dataclass
class NewShares:
    """Printed recovery shares just made (Vault.new_org_recovery)."""

    shares: list[tuple[int, bytes]]
    recovery_pk: str
    wrapped_kek: str  # what they open on this device
    server_blob: dict  # what they open anywhere else


def open_server_keypair(recover_resp: dict, server_kek: bytes | bytearray) -> KeyPair | None:
    """Decrypt the account keypair returned by /api/auth/recover.

    Returns None when the server holds no keypair yet. Raises RuntimeError if
    it cannot be opened with the KEK derived from the server's salt.
    """
    from ..crypto.aead import decrypt_account_bundle

    blob_hex = recover_resp.get("encrypted_keypair") or ""
    if not blob_hex:
        return None
    try:
        kp_data, genesis, pre_anchor = decrypt_account_bundle(
            envelope_blob=bytes.fromhex(blob_hex),
            kek=server_kek,
            user_object_id=ulid_to_bytes(recover_resp["user_id"]),
        )
    except Exception as exc:
        raise RuntimeError("Server keypair cannot be opened") from exc
    try:
        keypair = KeyPair.from_private_only(bytes(kp_data))
        keypair.confirmed_genesis = genesis
        keypair.pre_anchor = pre_anchor
        return keypair
    finally:
        kp_data[:] = b"\x00" * len(kp_data)


def recover_with_password(
    post: Callable[[dict], Optional[dict]],
    username: str,
    password: str,
    salt: bytes,
    params: Argon2Params,
    unlock_code: Optional[str] = None,
) -> tuple[bytearray, dict]:
    """POST /api/auth/recover with the auth proof of ``password``.

    ``unlock_code`` is an admin's one-time unlock code ('sezam
    unlock-recovery'): it gets the proof checked while the name is locked.

    ``post(body)`` sends the request and raises ServerError on a refusal. The canonical NFC proof goes first; an account
    created before normalization (lockout review M8) gets the typed and the
    decomposed form after a 401. Returns the KEK and the response; the
    caller zeroizes the KEK.
    """
    from ..crypto.kdf import password_forms

    forms = password_forms(password)
    for index, form in enumerate(forms):
        kek, auth_proof = derive_kek_and_proof(form, salt, params, exact=True)
        try:
            # The params let an account stored without them adopt the real
            # ones once the proof matches (lockout review N2).
            body = {
                "username": username,
                "auth_proof": auth_proof.hex(),
                "argon2_params": params.account_dict(),
            }
            if unlock_code:
                body["unlock_code"] = unlock_code.strip()
            resp = post(body) or {}
        except RuntimeError as exc:
            kek[:] = b"\x00" * len(kek)
            if index + 1 < len(forms) and server_error(exc, 401):
                continue
            raise
        finally:
            auth_proof[:] = b"\x00" * len(auth_proof)
        return kek, resp
    raise AssertionError("password_forms is never empty")


def recover_refusal(exc: Exception) -> Optional[str]:
    """What to tell the user when /recover refused to check the password.

    Review 688edcb V2: 423/429 fell through to "you have no account here" and
    the invitation prompt, steering the owner to create a second account.
    """
    if server_error(exc, 429):
        return (
            "Server docasne odmieta dalsie pokusy o prihlasenie heslom pre tento ucet "
            "alebo z tejto adresy (prilis vela zlych pokusov). Skus to znova o par minut, "
            "zo siete, z ktorej si sa uz prihlasoval, alebo s jednorazovym kodom od admina "
            "('sezam unlock-recovery <user-id>' na jeho zariadeni, potom "
            "'sezam connect URL --unlock-code KOD')."
        )
    if server_error(exc, 423):
        return (
            "Heslo nesedi a ucet je po vela zlych pokusoch docasne zamknuty: dalsi pokus "
            "server overi az o par minut. Zamok moze hned zrusit administrator "
            "('sezam unlock-recovery <user-id>' da jednorazovy kod pre "
            "'sezam connect URL --unlock-code KOD')."
        )
    return None


def server_account_kdf(meta: dict, db: Optional[VaultDB] = None) -> Argon2Params:
    """KDF params of the account key material described by ``/api/meta``.

    Lockout review N2: an account stored before per-account params is
    reported with the server default (128 MiB), which opens nothing when it
    was created with other params. A local vault holding the SAME salt holds
    the material's real params, so they win; otherwise the server's params
    are used, and none at all is an error instead of a guess.
    """
    if db is not None:
        local_salt = db.get_meta("argon2_salt")
        local_params = db.get_meta_json("argon2_params")
        if local_salt and local_params and local_salt.lower() == str(
            meta.get("argon2_salt") or ""
        ).lower():
            return Argon2Params.from_dict(local_params)
    if not meta.get("argon2_params"):
        raise RuntimeError("Server did not return the account KDF parameters")
    announced = meta["argon2_params"]
    # Review d615826: a server announcing a password change elsewhere (new
    # salt, higher key_epoch) chose the params too, and cheap ones made the
    # auth proof this device then sends crackable offline. The core's account
    # bounds apply (core/src/kdf.rs), the floor lowered only to params this
    # vault itself was made with.
    local_params = db.get_meta_json("argon2_params") if db is not None else None
    fields = ("time_cost", "memory_cost", "parallelism")
    refusal = sync_core.call(
        "account_kdf_refusal",
        **{k: announced.get(k) for k in fields},
        **({"hash_len": announced["hash_len"]} if "hash_len" in announced else {}),
        local={k: int(local_params[k]) for k in fields} if local_params else None,
    )
    if refusal is not None:
        raise RuntimeError(
            f"Server returned KDF parameters {refusal} "
            f"(time {announced.get('time_cost')}, memory {announced.get('memory_cost')} KiB); "
            "the password is not derived with them"
        )
    return Argon2Params.from_dict(announced)


def require_usable_password(password: str) -> None:
    """Refuse a new master password that some client could never type.

    A control character (a trailing \\r left by a Windows file piped into the
    CLI, a pasted tab or newline) cannot be entered in a browser or phone
    password field, so the account would be locked out of them (review
    688edcb, low).
    """
    if not password:
        raise ValueError("Master password cannot be empty.")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in password):
        raise ValueError(
            "Master password contains a control character (for example a line "
            "break or a \\r from a Windows file); other devices could not enter it."
        )


class VaultLocked(Exception):
    """Raised when vault operations are attempted while locked."""


class OrgRecoveryExistsError(Exception):
    """A repeated org-recovery setup was not confirmed (it voids old shares)."""


def _sealed_len(plaintext: bytes) -> int:
    """Exact length of encrypt(plaintext) with padding."""
    return HEADER_SIZE + len(pad(plaintext)) + TAG_SIZE


def require_syncable_entry(meta_plaintext: bytes, data_plaintext: bytes) -> None:
    """Review 526419e #1: an entry the server can never take is not saved.

    Stored locally it stayed unsynced for good; before the push split it also
    blocked every other object of the vault.
    """
    size = 4 + _sealed_len(meta_plaintext) + _sealed_len(data_plaintext)
    if payload_too_large(size):
        raise SyncUnitTooLarge(
            f"The entry is {size // 1024} KiB encrypted; the server takes at most "
            f"{MAX_OBJECT_PAYLOAD_BYTES // 1024} KiB per entry. Shorten the note or "
            "split it into several entries."
        )


class RekeyBlockedByConflicts(RuntimeError):
    """The folders to re-key hold unresolved sync conflicts (review e4cd15a #3)."""

    def __init__(self, object_ids: list[str]):
        super().__init__(
            "The folders to re-key have unresolved sync conflicts "
            f"({', '.join(object_ids)}). Settle them with 'sezam conflicts resolve ID "
            "--keep local|server' (the re-key then runs with the next 'sezam push')."
        )
        self.object_ids = object_ids


LOG_DETAILS = "the details of earlier log records"  # what a dead key of the log locks
DOES_NOT_OPEN = " (does not open)"  # after the name of such a folder, wherever folders are listed


def _sealed_folder_name(node_id: str, shared: bool = True) -> str:
    """A shared folder whose name is sealed under a key this account lacks
    (R18-L7), or one whose name does not open here (SPEC G4)."""
    return f"({'shared ' if shared else ''}folder {node_id[-8:]})"


def _sealed_item_name(entry_id: str) -> str:
    """An item that does not open, in a folder that does."""
    return f"(item {entry_id[-8:]}){DOES_NOT_OPEN}"


class Vault:
    """Main vault object — manages the encrypted store.

    Lifecycle:
      1. Vault.create(path, password) — first run
      2. vault = Vault(path)
      3. vault.unlock(password)
      4. ... CRUD operations ...
      5. vault.lock()
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._db = VaultDB(self.path / "sezam.db")
        self._dek_mgr: Optional[DEKManager] = None
        self._keypair: Optional[KeyPair] = None
        self._search = SearchIndex()
        self._audit: Optional[AuditLog] = None
        self._user_id: Optional[str] = None
        self._unlocked = False

    @property
    def is_unlocked(self) -> bool:
        return self._unlocked

    def _require_one_sync_unit(self, object_ids, what: str) -> None:
        """An atomic batch must fit the server's staging limits (review d150605 #3)."""
        total = 0
        for object_id in object_ids:
            row = self._db.fetchone(
                "SELECT 4 + length(encrypted_meta) + length(encrypted_data) AS size "
                "FROM entries WHERE id = ? UNION ALL "
                "SELECT length(encrypted_meta) FROM nodes WHERE id = ?",
                (object_id, object_id),
            )
            if row and payload_too_large(row["size"]):
                # Review d150605 S1: an item saved before the per-object check
                # made the batch, then failed every sync.
                raise SyncUnitTooLarge(
                    f"{what} has to send item {object_id}, which is "
                    f"{row['size'] // 1024} KiB encrypted; the server takes at most "
                    f"{MAX_OBJECT_PAYLOAD_BYTES // 1024} KiB per item. Shorten or split "
                    "it (e.g. a long note into several entries), then push again."
                )
            total += estimated_object_bytes(row["size"] if row else 200)
        require_fits_atomic_unit(len(object_ids), total, what)

    def _require_trusted_node_write(self, node_id: str) -> None:
        # Review 1141a20 (R9-E, state machine seed 737373): a process left
        # unlocked while another one changed the vault's password or identity
        # wrote the item and only then had its audit record refused: the
        # write was reported as failed, yet it was there.
        self.dek_mgr.require_current_kek()
        self._require_current_identity()
        if self._all_personal(node_id):
            return  # INV-7: a personal write never waits for the team log
        team = local_team_state(self._db)
        if team is None and self._db.get_meta(CONFIRMED_GENESIS_META) is None:
            return
        if log_trusted(self._db, self._user_id, self._keypair, team):
            return self._require_log_write_access(node_id)
        # The kept key of a rotation taken over without the log (R15, goal #429).
        kept = identity_continuation(self._db, self.dek_mgr._kek, self._user_id)
        if kept is not None:
            try:
                if log_trusted(self._db, self._user_id, kept, team):
                    return self._require_log_write_access(node_id)
            finally:
                kept.zeroize()
        if team is None:
            # R16-Z SM23c: a pin without its log is not an unconfirmed founder;
            # the way out is a pull, as the web and the push guard say (INV-7).
            raise RuntimeError("The independently confirmed team log is not downloaded yet; pull it first.")
        raise RuntimeError(
            "The team log's founder is not confirmed on this device; "
            "compare their fingerprint out of band and use 'sezam team-log confirm-founder'."
        )

    def _require_log_write_access(self, node_id: str) -> None:
        """A new write in a team folder needs the log's write access there.

        R16-N24 (stateful TeamLogMachine@42, gate 35 on 1529723): a former
        admin who handed the role back still held the folder's keys. Its new
        entry there was saved, then every push refused it ('sealed with an old
        key generation' after the admin's re-key, else 'team log gives no write
        access here') and it never left the outbox. The push judges a new write
        by teamlog.item_refusal (sealing): write access to the folder whose
        key seals it, so the write is refused here before it is saved.
        """
        state = projected_team_state(self._db, self._user_id)
        if state is None:
            return
        row = self._db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node_id,))
        found = state.dek_index.get(row["dek_id"]) if row and row["dek_id"] else None
        folder = found[0] if found else team_folder_at_or_above(self._db, state, node_id)
        if folder is not None and not teamlog.may_write(state, folder, self._user_id):
            raise RuntimeError("The team log gives this account no write access to this folder")

    def _require_owner_write(self, object_id: str, node_id: str, delete: bool = False) -> None:
        """A change to a folder or item another account made needs its
        owner, an admin, or write_policy 'shared' (spec 3.4).

        A member with write access to a team folder edited an admin's item
        there on the desktop (stateful run, team_log seed 66). The server
        refused it ('not owner (read-only)') on every push and the edit never
        left this device. The web and the phone show such an item read-only;
        here the edit is refused before it is saved. The owner and policy are
        the server's (pulled, unsigned): a lie can only refuse an edit or let
        through one the server refuses anyway.
        """
        row = self._db.fetchone(
            "SELECT owner_id, write_policy FROM object_write_policy WHERE object_id = ?",
            (object_id,),
        )
        if row is None or row["owner_id"] == self._user_id or row["write_policy"] == "shared":
            return
        if delete and self._all_personal(node_id):
            return  # the server lets a personal tree's owner clean it up
        team = local_team_state(self._db)
        if team is None or teamlog.is_admin(team, self._user_id):
            return
        raise RuntimeError(
            "Read-only: another account made this and did not share it for editing; "
            "only they or an admin can change it"
        )

    def _all_personal(self, *node_ids: str) -> bool:
        roots = set(personal_root_ids(self._db, self.dek_mgr))
        return all(in_personal_tree(self._db, n, roots) for n in node_ids)

    def _team_for(self, *node_ids: str) -> Optional[teamlog.TeamState]:
        """The team log as far as these nodes go: none for the personal tree,
        which holds no team folder (INV-7, capability run 403: a refused log
        blocks team operations only, never a personal one)."""
        return None if self._all_personal(*node_ids) else local_team_state(self._db)

    def _require_unlocked(self) -> None:
        if not self._unlocked:
            raise VaultLocked("Vault is locked. Call unlock() first.")

    @property
    def dek_mgr(self) -> DEKManager:
        self._require_unlocked()
        assert self._dek_mgr is not None
        return self._dek_mgr

    @property
    def keypair(self) -> KeyPair:
        self._require_unlocked()
        assert self._keypair is not None
        return self._keypair

    @property
    def current_kek(self) -> bytearray:
        """Expose the current KEK for key export/import operations.

        Only available while vault is unlocked.
        """
        self._require_unlocked()
        assert self._dek_mgr is not None
        return self._dek_mgr._kek

    @property
    def db(self) -> VaultDB:
        return self._db

    # ── Initialization ──

    @classmethod
    def create(
        cls,
        path: str | Path,
        password: str,
        argon2_params: Optional[Argon2Params] = None,
    ) -> Vault:
        """Create a new vault (first run wizard).

        1. Generate keypair
        2. Argon2id → KEK
        3. Create sezam.db with schema
        4. Create root DEK + audit DEK
        5. Create root node
        """
        require_usable_password(password)
        path = Path(path)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)

        vault = cls(path)
        set_aside_unfinished(vault._db.path)
        vault._db.open()
        vault._db.create_schema()

        # Argon2id params
        if argon2_params is None:
            argon2_params = Argon2Params()
        vault._db.set_meta_json("argon2_params", argon2_params.to_dict())

        # Generate salt and derive KEK
        salt = generate_salt()
        vault._db.set_meta("argon2_salt", salt.hex())
        kek = derive_kek(password, salt, argon2_params)

        # Generate keypair
        kp = generate_keypair()
        user_id = new_ulid()

        # Store encrypted keypair
        from ..crypto.aead import encrypt_keypair_wrap

        kek_dek_id = new_ulid()
        vault._db.set_meta("kek_dek_id", kek_dek_id)

        encrypted_kp = encrypt_keypair_wrap(
            keypair_data=kp.serialize_private(),
            kek=kek,
            kek_dek_id=ulid_to_bytes(kek_dek_id),
            user_object_id=ulid_to_bytes(user_id),
        )
        vault._db.set_meta("encrypted_keypair", encrypted_kp.hex())
        vault._db.set_meta("user_id", user_id)
        vault._db.set_meta("signing_pk", kp.signing_pk.hex())
        vault._db.set_meta("encryption_pk", kp.encryption_pk.hex())
        vault._db.set_meta("key_epoch", "0")

        # Initialize DEK manager
        vault._dek_mgr = DEKManager(vault._db, kek, lambda: (vault._user_id, vault._keypair))
        vault._keypair = kp
        vault._user_id = user_id
        vault._unlocked = True

        # Create root DEK and audit DEK
        root_dek_id, root_dek = vault._dek_mgr.create_dek("root")
        vault._dek_mgr.create_dek("audit")

        # Create root node
        root_node_id = new_ulid()
        root_meta = NodeMeta(name="Root")
        encrypted_meta = encrypt(
            plaintext=root_meta.to_json(),
            dek=root_dek,
            dek_id=ulid_to_bytes(root_dek_id),
            object_id=ulid_to_bytes(root_node_id),
            version=1,
            blob_kind=BlobKind.NODE_META,
        )

        outbox.queue_write(vault._db, root_node_id)
        vault._db.execute(
            "INSERT INTO nodes (id, parent_id, encrypted_meta, dek_id, version, is_deleted) "
            "VALUES (?, NULL, ?, ?, 1, 0)",
            (root_node_id, encrypted_meta, root_dek_id),
        )
        # Nothing an older client applied: no check of the local tables.
        vault._db.set_meta(WRITES_AUDITED_META, "1")
        from .ai_access import seal_new_vault

        seal_new_vault(vault._db, kek)
        # Last: a vault without it is an unfinished one (db.unfinished_vault).
        vault._db.set_meta("root_node_id", root_node_id)
        vault._db.conn.commit()

        # Same state as after unlock(): actions in this session are audited.
        vault._audit = AuditLog(vault._db)

        # Build search index
        vault._rebuild_search_index()

        return vault

    # ── Unlock / Lock ──

    def unlock(self, password: str) -> None:
        """Unlock vault with master password (lazy unlock flow, spec 5.1).

        1. Argon2id → KEK (~1s)
        2. Decrypt keypair
        3. Unlock all DEKs
        4. Decrypt all encrypted_meta → build FTS index
        5. Values = on-demand
        """
        if not self._db.exists():
            raise FileNotFoundError("Vault not found. Run 'sezam init' first.")
        if unfinished_vault(self._db.path):
            raise VaultUnfinished()

        self._db.open()

        try:
            kek = self._password_kek(password)
        except BaseException:
            self._db.close()
            raise
        if kek is None:
            self._db.close()
            raise ValueError("Wrong master password")
        self._unlock_kek(kek)
        self._drop_key_change_snapshot()

    def unlock_with_kek(self, kek: bytes | bytearray, *, settle: bool = True) -> None:
        """Unlock with an already-derived KEK (short-lived CLI session).

        Lets a cached session reopen the vault without ever storing the
        master password itself. Raises ValueError if the KEK is wrong.
        ``settle`` False: nothing is written (R11-P0-5, the unlock after the
        AI brake; the account anchor pin and the rest wait for the next one).
        """
        if not self._db.exists():
            raise FileNotFoundError("Vault not found. Run 'sezam init' first.")
        if len(kek) != 32:
            raise ValueError("Wrong master password")
        if unfinished_vault(self._db.path):
            raise VaultUnfinished()
        self._db.open()
        self._unlock_kek(bytearray(kek), settle=settle)

    def verify_password(self, password: str) -> bool:
        """True when ``password`` opens this vault's keypair (no state change).

        Server connect derives the account auth proof and KEK from the typed
        password; a typo there would bind the account to a password that
        opens nothing, so callers check it against the local vault first.
        """
        return self.password_form(password) is not None

    def password_form(self, password: str) -> Optional[str]:
        """The form of ``password`` (see kdf.password_forms) that opens this vault.

        Anything derived from the local salt next to this vault's keypair
        (e.g. the auth proof uploaded with it) must use this form.
        """
        found = self._password_kek(password, with_form=True)
        if found is None:
            return None
        form, kek = found
        kek[:] = b"\x00" * len(kek)
        return form

    def _password_kek(self, password: str, *, with_form: bool = False):
        """The KEK ``password`` derives for this vault, or None if it opens nothing.

        NFC first; a vault created before normalization (lockout review M8)
        opens with the password as typed or decomposed then.
        """
        from ..crypto.aead import decrypt_keypair_wrap
        from ..crypto.kdf import password_forms

        params = Argon2Params.from_dict(self._db.get_meta_json("argon2_params"))
        salt = bytes.fromhex(self._db.get_meta("argon2_salt"))
        envelope = bytes.fromhex(self._db.get_meta("encrypted_keypair"))
        user_object_id = ulid_to_bytes(self._db.get_meta("user_id"))
        for form in password_forms(password):
            kek = derive_kek(form, salt, params, exact=True)
            try:
                kp_data = decrypt_keypair_wrap(
                    envelope_blob=envelope, kek=kek, user_object_id=user_object_id
                )
            except Exception:
                kek[:] = b"\x00" * len(kek)
                continue
            kp_data[:] = b"\x00" * len(kp_data)
            return (form, kek) if with_form else kek
        return None

    def _record_account_anchor(self) -> None:
        with self._db.transaction(immediate=True):
            record_account_anchor(self._db, self._keypair)

    def _under_sync_lock(self, what: str, settle, wait: bool = True) -> bool:
        """Review 9 E3: the unlock pinned the account anchor and folded
        personal folder keys with the write lock alone. A sync of another
        Sezam program waiting for the server (its write lock given up) then
        saw its pins and keys change under it. Both take the sync lock now.
        INV-7: the unlock never waits long for it nor fails on it; while
        another program syncs, ``what`` stays as it was until the next unlock.
        The wait is the shorter of UNLOCK_SYNC_WAIT and the caller's lock
        timeout, and none when ``wait`` is off (an earlier step of the same
        unlock found the lock busy: the waits did not add up, R17 #500).
        Returns whether ``settle`` ran."""
        path = getattr(self._db, "path", None)
        if path is None:
            settle()
            return True
        timeout = min(UNLOCK_SYNC_WAIT, oplock.DEFAULT_TIMEOUT) if wait else 0.0
        with ExitStack() as held:
            try:
                held.enter_context(oplock.exclusive(path, timeout=timeout))
            except oplock.VaultBusy:
                logger.warning("Another Sezam program is syncing; %s is settled at the next unlock", what)
                return False
            try:
                settle()
            except sqlite3.OperationalError as exc:
                # R11-P0-5: another program inside SQLite's write transaction
                # (not ours to wait for): the same as a busy vault lock.
                if "locked" not in str(exc) and "busy" not in str(exc):
                    raise
                logger.warning("Another program writes the vault; %s is settled at the next unlock", what)
                return False
        return True

    def _unlock_kek(self, kek: bytearray, *, settle: bool = True) -> None:
        # What is read below is this process's generation of the vault (H10).
        self._db.pin_generation()
        # Decrypt keypair to verify the KEK
        user_id = self._db.get_meta("user_id")
        encrypted_kp_hex = self._db.get_meta("encrypted_keypair")
        signing_pk = bytes.fromhex(self._db.get_meta("signing_pk"))
        encryption_pk = bytes.fromhex(self._db.get_meta("encryption_pk"))

        from ..crypto.aead import decrypt_keypair_wrap

        try:
            kp_data = decrypt_keypair_wrap(
                envelope_blob=bytes.fromhex(encrypted_kp_hex),
                kek=kek,
                user_object_id=ulid_to_bytes(user_id),
            )
        except Exception:
            kek[:] = b"\x00" * len(kek)
            self._db.close()
            raise ValueError("Wrong master password")

        try:
            self._keypair = KeyPair.from_private_bytes(kp_data, signing_pk, encryption_pk)
            synced = settle and self._under_sync_lock("the account anchor", self._record_account_anchor)
        except Exception:
            kek[:] = bytes(len(kek))
            self.lock()
            raise
        finally:
            kp_data[:] = bytes(len(kp_data))

        self._user_id = user_id
        self._dek_mgr = DEKManager(self._db, kek, lambda: (self._user_id, self._keypair))
        self._dek_mgr.classify_legacy_foreign_deks(store=settle)
        self._dek_mgr.unlock_all_deks()
        self._audit = AuditLog(self._db)
        self._unlocked = True
        if not settle:
            self._rebuild_search_index()
            return
        try:
            self._under_sync_lock(
                "personal folder keys",
                lambda: fold_personal_tree_keys(self._db, self._dek_mgr),
                wait=synced,
            )
        except Exception:
            logger.warning("A personal folder stays on a key the server lacks", exc_info=True)
        if self._db.get_meta(key_store.BACKFILL_DUE_META) == "1":
            # Review C9: once after the 3 -> 4 upgrade (a migration, not a read).
            try:
                self._under_sync_lock(
                    "kept keys", lambda: key_store.backfill_if_due(self._db, self._dek_mgr), wait=synced)
            except (sqlite3.Error, CryptoError, OSError, ValueError, RuntimeError):
                logger.warning("The keys this device opened are kept at the next sync", exc_info=True)

        # Build FTS index from decrypted metadata
        self._rebuild_search_index()

        from .ai_access import HELD_ELSEWHERE, flush_pending_audit, settle_marker

        try:
            settle_marker(self)  # R11-P0-5: an 'off' only the marker holds
        except HELD_ELSEWHERE:
            logger.warning("The AI 'off' marker is not in the vault rows yet", exc_info=True)
        try:
            flush_pending_audit(self)
        except Exception:
            logger.warning("Queued AI access audit records were not written", exc_info=True)

    def lock(self) -> None:
        """Lock vault — zeroize all key material and search index."""
        if self._dek_mgr:
            self._dek_mgr.zeroize()
            self._dek_mgr = None
        if self._keypair:
            self._keypair.zeroize()
            self._keypair = None
        self._search.clear()
        self._audit = None
        self._unlocked = False
        self._user_id = None
        self._db.close()

    # ── Audit logging ──

    def _audit_log(
        self, action: str, detail_plaintext: Optional[bytes] = None, *, strict: bool = False
    ) -> None:
        """Append an audit log record for the current operation.

        Silently skips if audit log or keypair not available (e.g., during init).
        ``strict=True`` raises instead, for actions that must not run unaudited;
        it also raises when the details cannot be encrypted, because a record
        without them does not say what the action was about.
        """
        if not self._audit or not self._keypair or not self._user_id:
            if strict:
                raise RuntimeError("Audit log is not available")
            return
        # Review 1141a20 (R9-E): the check and the record in one write
        # transaction. Another process rebinding the vault between them got
        # the record signed under the dead id and generation.
        with self._db.transaction(immediate=True):
            self._require_current_identity()
            if strict:
                self._append_audit(action, detail_plaintext, strict=True)
                return
            try:
                with self._db.transaction():
                    self._append_audit(action, detail_plaintext)
            except Exception:
                # Audit log failure must not break CRUD operations, but must not be silent.
                logger.warning("Audit record for %r could not be written", action, exc_info=True)

    def _require_current_identity(self) -> None:
        """Review a159e97 H10: the GUI or 'mcp-serve' stayed unlocked while
        another process rebound the vault to the server's account id (or its
        keypair). Its audit records were signed under the dead id; the server
        refused them as 'Invalid audit signature' and every push of the vault
        stuck on them. A process whose identity is no longer the vault's signs
        nothing."""
        if not self._keypair or not self._user_id:
            return
        stored_id = self._db.get_meta("user_id")
        stored_pk = self._db.get_meta("signing_pk")
        if (stored_id and stored_id != self._user_id) or (
            stored_pk and stored_pk != self._keypair.signing_pk.hex()
        ):
            raise IdentityChangedElsewhere(
                "Another Sezam program bound this vault to another account identity; "
                "lock the vault and unlock it again."
            )
        self._db.require_generation()

    def _append_audit(
        self, action: str, detail_plaintext: Optional[bytes], *, strict: bool = False
    ) -> None:
        # Get audit DEK for encrypting details
        audit_dek = None
        audit_dek_id = None
        if detail_plaintext and self._dek_mgr:
            try:
                audit_dek_id, audit_dek = self._dek_mgr.get_audit_dek()
            except Exception:
                if strict:
                    raise
                logger.warning("Audit DEK unavailable; audit detail is omitted", exc_info=True)
                audit_dek = audit_dek_id = None
        if strict and detail_plaintext and audit_dek is None:
            raise RuntimeError("Audit DEK is not available; the record would lose its details")

        self._audit.append(
            actor_id=self._user_id,
            action=action,
            signing_key=self._keypair.to_nacl_signing_key(),
            detail_plaintext=detail_plaintext,
            audit_dek=audit_dek,
            audit_dek_id=audit_dek_id,
        )

    # ── Node operations ──

    def create_node(
        self,
        name: str,
        parent_id: Optional[str] = None,
        tier: Optional[int] = None,
        create_dek: bool = True,
        ai_read_secret: Optional[bool] = None,
    ) -> str:
        """Create a new folder node.

        Args:
            name: Folder name.
            parent_id: Parent node ID (None = under root).
            tier: Access tier (None = inherit).
            create_dek: Whether to create a new folder DEK (True for folders).

        Returns:
            Node ID.
        """
        self._require_unlocked()

        if parent_id is None:
            parent_id = self._db.get_meta("root_node_id")

        self._require_trusted_node_write(parent_id)
        self._require_within_depth(parent_id)

        # A personal tree has one key, as on the web and the phone: the server
        # takes no key of a member's that names a folder, so a folder key
        # there never left this device and the folder's items were unreadable
        # on every other one.
        if create_dek and in_personal_tree(
            self._db, parent_id, set(personal_root_ids(self._db, self.dek_mgr))
        ):
            create_dek = False
        # Review e443cbc R15 (goal #429): nor does a folder in a team folder, as
        # on the web and the phone. Its own key was not in the log, so every
        # client refused what it sealed and the server each item put there.
        team = self._team_for(parent_id)
        if create_dek and team_folder_at_or_above(self._db, team, parent_id):
            create_dek = False
        # Stateful run p521 (review H8): nor does a member's folder anywhere in
        # the company tree. The server takes no member's key naming a folder
        # and holds back what is sealed with it; like any company folder it
        # is sealed with its parent's key.
        if create_dek and team is not None and not teamlog.is_admin(team, self._db.get_meta("user_id")):
            create_dek = False

        node_id = new_ulid()
        meta = NodeMeta(name=name, tier=tier, ai_read_secret=ai_read_secret)

        # Encrypt meta with the PARENT's DEK (spec: encrypted_meta encrypted by parent's folder DEK)
        parent_dek_id_str, parent_dek = self.dek_mgr.get_dek_for_node(parent_id)

        if not create_dek:
            dek_id = parent_dek_id_str
        else:
            # We'll create the DEK after inserting the node (FK constraint: deks.node_id → nodes.id)
            dek_id = parent_dek_id_str  # temporary — will update after DEK creation

        encrypted_meta = encrypt(
            plaintext=meta.to_json(),
            dek=parent_dek,
            dek_id=ulid_to_bytes(parent_dek_id_str),
            object_id=ulid_to_bytes(node_id),
            version=1,
            blob_kind=BlobKind.NODE_META,
        )

        # A crash between these writes must not leave a folder pointing at
        # its parent's DEK, so they commit together.
        with self._db.transaction():
            # Insert node first (so DEK can reference it)
            outbox.queue_write(self._db, node_id)
            self._db.execute(
                "INSERT INTO nodes (id, parent_id, encrypted_meta, dek_id, version, is_deleted) "
                "VALUES (?, ?, ?, ?, 1, 0)",
                (node_id, parent_id, encrypted_meta, dek_id),
            )
            key_store.keep_opened(self.dek_mgr, dek_id)  # the key is stored with the text (own_text.py)

            if create_dek:
                # Now create folder DEK (node exists, FK satisfied)
                new_dek_id, _ = self.dek_mgr.create_dek("folder", node_id)
                # Update node to point to its own DEK
                self._db.execute(
                    "UPDATE nodes SET dek_id = ? WHERE id = ?",
                    (new_dek_id, node_id),
                )

        self._audit_log("write", json.dumps({"target": node_id, "name": name}).encode())
        return node_id

    def create_personal_folder(self, name: str) -> str:
        """Create a personal folder with a DEK that has NO admin envelope.

        Only the creating user can decrypt (DEK wrapped with their KEK only).
        Admin sees the encrypted blob but cannot read contents.

        TL7: a personal root, top-level and not below the (organisation's)
        root; listings show it among the root's folders (``list_nodes``).

        Returns:
            Node ID.
        """
        self._require_unlocked()

        node_id = new_ulid()
        root_id = self._db.get_meta("root_node_id")

        # We need the parent DEK to encrypt meta initially, but the node
        # will have its OWN personal DEK.  Encrypt meta with the personal DEK
        # so only the owner can decrypt the folder name too.

        # Insert node first with a temporary dek_id (root DEK) so FK is valid
        parent_dek_id_str, parent_dek = self.dek_mgr.get_dek_for_node(root_id)

        # Use parent DEK temporarily for the insert
        meta = NodeMeta(name=name, personal=True)
        temp_encrypted_meta = encrypt(
            plaintext=meta.to_json(),
            dek=parent_dek,
            dek_id=ulid_to_bytes(parent_dek_id_str),
            object_id=ulid_to_bytes(node_id),
            version=1,
            blob_kind=BlobKind.NODE_META,
        )

        # Committed together: a half-created personal folder would sit
        # under the root DEK, readable by everyone who holds it.
        with self._db.transaction():
            outbox.queue_write(self._db, node_id)
            self._db.execute(
                "INSERT INTO nodes (id, parent_id, encrypted_meta, dek_id, version, is_deleted) "
                "VALUES (?, NULL, ?, ?, 1, 0)",
                (node_id, temp_encrypted_meta, parent_dek_id_str),
            )

            # Create DEK with scope='personal' — NO access_envelopes for anyone else
            dek_id, dek = self.dek_mgr.create_dek("personal", node_id)

            # Re-encrypt meta with the personal DEK (not root DEK)
            encrypted_meta = encrypt(
                plaintext=meta.to_json(),
                dek=dek,
                dek_id=ulid_to_bytes(dek_id),
                object_id=ulid_to_bytes(node_id),
                version=1,
                blob_kind=BlobKind.NODE_META,
            )

            # Update node to use the personal DEK and re-encrypted meta
            self._db.execute(
                "UPDATE nodes SET dek_id = ?, encrypted_meta = ? WHERE id = ?",
                (dek_id, encrypted_meta, node_id),
            )

        self._audit_log(
            "write",
            json.dumps({"target": node_id, "name": name, "scope": "personal"}).encode(),
        )
        return node_id

    def read_node(self, node_id: str) -> dict:
        """Read and decrypt one folder's metadata."""
        self._require_unlocked()

        row = self._db.fetchone(
            "SELECT id, parent_id, encrypted_meta, dek_id, version "
            "FROM nodes WHERE id = ? AND is_deleted = 0",
            (node_id,),
        )
        if row is None:
            raise KeyError(f"Node not found: {node_id}")

        meta = self._open_node(row)
        return {
            "id": row["id"],
            "parent_id": row["parent_id"],
            "name": meta.name,
            "tier": meta.tier,
            "ai_read_secret": meta.ai_read_secret,
        }

    def list_nodes(self, parent_id: Optional[str] = None) -> list[dict]:
        """List child nodes of a parent (decrypted).

        The root's folders include this account's personal roots (TL7): they
        are top-level, but shown, found by path and tree-listed as the root's.
        One whose name does not open here is listed without it (SPEC G4,
        _has_a_line): what is in it may open.
        """
        self._require_unlocked()

        root_id = self._db.get_meta("root_node_id")
        if parent_id is None:
            parent_id = root_id

        rows = [row for place in self._same_place(parent_id) for row in self._db.fetchall(
            "SELECT id, parent_id, encrypted_meta, dek_id, version "
            "FROM nodes WHERE parent_id = ? AND is_deleted = 0", (place,))]
        shared_tops, mine = set(), cache(self._folders_of_mine)
        if parent_id == root_id:
            own_tops = set(personal_root_ids(self._db, self.dek_mgr))
            own_tops |= {r["id"] for r in self._db.fetchall(
                "SELECT id FROM nodes WHERE parent_id IS NULL AND is_deleted = 0") if self.does_not_open(r["id"])}
            shared_tops = set(self._shared_top_ids(root_id, mine))
            extra = sorted((own_tops | shared_tops) - {root_id} - {row["id"] for row in rows})
            if extra:
                rows += self._db.fetchall(
                    "SELECT id, parent_id, encrypted_meta, dek_id, version FROM nodes "
                    f"WHERE id IN ({','.join('?' * len(extra))})",
                    tuple(extra),
                )

        results = []
        for row in rows:
            try:
                meta = self._open_node(row)
                results.append({
                    "id": row["id"],
                    "name": meta.name,
                    "tier": meta.tier,
                    "ai_read_secret": meta.ai_read_secret,
                    "parent_id": row["parent_id"],
                })
            except Exception:
                if row["id"] in shared_tops or self._has_a_line(row["id"], mine):
                    results.append({
                        "id": row["id"], "name": _sealed_folder_name(row["id"], row["id"] in shared_tops), "tier": None,
                        "ai_read_secret": None, "parent_id": row["parent_id"],
                    })

        return sorted(results, key=lambda x: x["name"].lower())

    def _shown_closed(self, row, folder_id: str) -> bool:
        """Whether a folder or item in ``folder_id`` that does not open here is
        listed all the same, under a stand-in name (SPEC G4: what is held is
        never left out without a word).

        In every folder but the root: who sees the folder reads it, so what is
        in it is for him. Every device also holds the others' private folders;
        they lie in no folder he sees. But a pull hangs in the root what it has
        no folder for (_reattach_orphans), so there what is under a key of
        somebody else's stays out."""
        return folder_id != self._db.get_meta("root_node_id") or header_key(
            row["encrypted_meta"]) not in (self._db.get_meta_json("foreign_dek_ids") or [])

    @oplock.writes  # R16-M1: the version read is the one replaced (a pull's apply waits)
    def rename_node(self, node_id: str, new_name: str) -> None:
        """Rename a folder node (re-encrypt meta with new name)."""
        self._require_unlocked()
        self._require_trusted_node_write(node_id)
        self._require_owner_write(node_id, node_id)

        row = self._db.fetchone(
            "SELECT id, parent_id, encrypted_meta, dek_id, version "
            "FROM nodes WHERE id = ? AND is_deleted = 0",
            (node_id,),
        )
        if row is None:
            raise KeyError(f"Node not found: {node_id}")

        def key_of_the_name() -> tuple[str, bytearray]:
            held = self._node_meta_dek(row)
            if self._key_in_place(row["encrypted_meta"], held[0], row["parent_id"]) is None:
                return self.dek_mgr.get_dek_for_node(row["parent_id"])
            return held

        parent_dek_id, parent_dek = self._key_to_type_on(node_id, key_of_the_name)
        try:
            meta = self._open_node(row)
        except (CryptoError, ValueError):
            meta = NodeMeta(name=new_name)  # rekey_net: the way out for a name that does not open
        meta.name = new_name
        new_version = row["version"] + 1

        encrypted_meta = encrypt(
            plaintext=meta.to_json(),
            dek=parent_dek,
            dek_id=ulid_to_bytes(parent_dek_id),
            object_id=ulid_to_bytes(node_id),
            version=new_version,
            blob_kind=BlobKind.NODE_META,
        )

        with self._db.transaction():
            outbox.queue_write(self._db, node_id)
            self._db.execute(
                "UPDATE nodes SET encrypted_meta = ?, version = ? WHERE id = ?",
                (encrypted_meta, new_version, node_id),
            )
            key_store.keep_opened(self.dek_mgr, parent_dek_id)
        self._rebuild_search_index()

    def delete_node(self, node_id: str) -> None:
        """Soft-delete a folder subtree as versioned sync tombstones.

        Recoverable with vault.trash.restore_node.
        """
        self._require_unlocked()
        self._require_trusted_node_write(node_id)
        self._require_owner_write(node_id, node_id, delete=True)
        row = self._db.fetchone(
            "SELECT parent_id FROM nodes WHERE id = ? AND is_deleted = 0",
            (node_id,),
        )
        if row is None:
            raise KeyError(f"Node not found: {node_id}")
        if row["parent_id"] is None:
            raise ValueError("Cannot delete the root folder")

        subtree = self._db.fetchall(
            "WITH RECURSIVE subtree(id) AS ("
            "SELECT id FROM nodes WHERE id = ? "
            "UNION ALL "
            "SELECT nodes.id FROM nodes JOIN subtree ON nodes.parent_id = subtree.id"
            ") SELECT id FROM subtree",
            (node_id,),
        )
        node_ids = [item["id"] for item in subtree]
        entry_count = self._db.fetchone(
            f"SELECT COUNT(*) AS count FROM entries "
            f"WHERE is_deleted = 0 AND node_id IN ({','.join('?' for _ in node_ids)})",
            tuple(node_ids),
        )["count"]
        node_count = self._db.fetchone(
            f"SELECT COUNT(*) AS count FROM nodes "
            f"WHERE is_deleted = 0 AND id IN ({','.join('?' for _ in node_ids)})",
            tuple(node_ids),
        )["count"]

        # A folder delete is a bulk change: keep a whole-vault copy besides
        # the tombstones (lockout review M2). No copy, no delete.
        take_snapshot(self._db, "delete-folder")
        self._db.begin()
        try:
            for item_id in node_ids:
                outbox.queue_writes(
                    self._db, "entries", "node_id = ? AND is_deleted = 0", (item_id,)
                )
                outbox.queue_writes(self._db, "nodes", "id = ? AND is_deleted = 0", (item_id,))
            self._db.executemany(
                "UPDATE entries SET is_deleted = 1, "
                "version = version + 1 WHERE node_id = ? AND is_deleted = 0",
                [(item_id,) for item_id in node_ids],
            )
            self._db.executemany(
                "UPDATE nodes SET is_deleted = 1, "
                "version = version + 1 WHERE id = ? AND is_deleted = 0",
                [(item_id,) for item_id in node_ids],
            )
            queued_base.leave_the_queue(self._db)
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

        self._rebuild_search_index()
        self._audit_log(
            "delete",
            json.dumps(
                {"target": node_id, "nodes": node_count, "entries": entry_count}
            ).encode(),
        )

    # ── Entry operations ──

    def create_entry(
        self,
        node_id: str,
        name: str,
        fields: list[dict],
        tier: Optional[int] = None,
        tags: Optional[list[str]] = None,
        ai_read_secret: Optional[bool] = None,
        allowed_actions: Optional[list[str]] = None,
    ) -> str:
        """Create a new entry in a node.

        Args:
            node_id: Parent node ID.
            name: Entry name.
            fields: List of field dicts: [{key, value, sensitive?, sort_order?, field_type?}].
            tier: Access tier (None = inherit).
            tags: Optional tags.

        Returns:
            Entry ID.
        """
        self._require_unlocked()

        self._require_trusted_node_write(node_id)
        self._require_within_depth(node_id)
        entry_id = new_ulid()
        entry_meta = EntryMeta(
            name=name,
            tier=tier,
            tags=tags or [],
            ai_read_secret=ai_read_secret,
            allowed_actions=allowed_actions,
        )
        entry_data = EntryData(
            fields=[EntryField.from_dict(f) for f in fields]
        )
        require_syncable_entry(entry_meta.to_json(), entry_data.to_json())
        dek_id, dek = self.dek_mgr.get_dek_for_node(node_id)

        # Tier 2 entries get their own DEK (spec 2.3: cryptographic tier enforcement)
        entry_dek_id_str = None  # NULL = inherit from folder
        if tier == 2:
            self._refuse_tier2_in_team_folder(node_id)
            tier2_dek_id, tier2_dek = self.dek_mgr.create_dek("tier2", node_id)
            dek_id = tier2_dek_id
            dek = tier2_dek
            entry_dek_id_str = tier2_dek_id

        encrypted_meta = encrypt(
            plaintext=entry_meta.to_json(),
            dek=dek,
            dek_id=ulid_to_bytes(dek_id),
            object_id=ulid_to_bytes(entry_id),
            version=1,
            blob_kind=BlobKind.ENTRY_META,
        )

        encrypted_data = encrypt(
            plaintext=entry_data.to_json(),
            dek=dek,
            dek_id=ulid_to_bytes(dek_id),
            object_id=ulid_to_bytes(entry_id),
            version=1,
            blob_kind=BlobKind.ENTRY_DATA,
        )

        with self._db.transaction():
            outbox.queue_write(self._db, entry_id)
            self._db.execute(
                "INSERT INTO entries (id, node_id, encrypted_meta, encrypted_data, dek_id, version, is_deleted) "
                "VALUES (?, ?, ?, ?, ?, 1, 0)",
                (entry_id, node_id, encrypted_meta, encrypted_data, entry_dek_id_str),
            )
            key_store.keep_opened(self.dek_mgr, dek_id)

        # Update search index
        node_path = self._build_node_path(node_id)
        self._search.add_entry(
            entry_id=entry_id,
            node_id=node_id,
            node_path=node_path,
            name=name,
            field_keys=[f["key"] for f in fields],
            tags=tags or [],
        )

        self._audit_log("write", json.dumps({"target": entry_id, "name": name}).encode())
        return entry_id

    def read_entry(self, entry_id: str, *, audit: bool = True) -> dict:
        """Read and decrypt an entry (meta + data). ``audit`` False: no
        'read' record (the AI brake's end of the agent's logins, R11-P0-5,
        which the 'ai_off' record covers)."""
        self._require_unlocked()

        row = self._db.fetchone(
            "SELECT id, node_id, encrypted_meta, encrypted_data, dek_id, version "
            "FROM entries WHERE id = ? AND is_deleted = 0",
            (entry_id,),
        )
        if row is None:
            raise KeyError(f"Entry not found: {entry_id}")

        meta, data = self._open_entry(row)
        result = {
            "id": row["id"],
            "node_id": row["node_id"],
            "name": meta.name,
            "tier": meta.tier,
            "tags": meta.tags,
            "ai_read_secret": meta.ai_read_secret,
            "allowed_actions": meta.allowed_actions,
            "local_root": meta.local_root,
            "max_session_minutes": meta.max_session_minutes,
            "remote_root": meta.remote_root,
            "created_at": meta.created_at,
            "modified_at": meta.modified_at,
            "fields": [f.to_dict() for f in data.fields],
            "version": row["version"],
        }
        if audit:
            self._audit_log("read", json.dumps({"target": entry_id}).encode())
        return result

    def _open_entry(self, row) -> tuple[EntryMeta, EntryData]:
        """An item's row opened whole, also what another program wrote into it
        and this one has no name for (models ``others``): a change starts from
        it, so that stays (the phone's notes were lost by an edit here)."""
        text = self._opened(row, self._entry_key, BlobKind.ENTRY_META, BlobKind.ENTRY_DATA).text
        return EntryMeta.from_json(text[BlobKind.ENTRY_META]), EntryData.from_json(text[BlobKind.ENTRY_DATA])

    def _entry_key(self, row) -> tuple[str, bytearray]:
        """The usual key of an item: its own, or its folder's."""
        if row["dek_id"] is None:
            return self.dek_mgr.get_dek_for_node(row["node_id"])
        return row["dek_id"], self.dek_mgr.unlock_dek(row["dek_id"])

    def _opened(self, row, usual_key: Callable, *kinds: BlobKind) -> OwnText:
        """The blobs ``kinds`` of a folder or item, as every reader opens them:
        with the usual key; where that one is not here or does not open them,
        my own unsent text with the key it was typed under (own_text)."""
        try:
            dek_id, dek = usual_key(row)
            return OwnText(dek_id, dek, {
                kind: decrypt(
                    row["encrypted_data" if kind == BlobKind.ENTRY_DATA else "encrypted_meta"], dek,
                    ulid_to_bytes(row["id"]), row["version"], expected_blob_kind=kind)
                for kind in kinds})
        except NOT_OPENED:
            mine = own_text(self.dek_mgr, row["id"])
            if mine is None:
                raise
            return mine

    def _key_to_type_on(self, object_id: str, usual_key: Callable) -> tuple[str, bytearray]:
        """The key a change is sealed with: the usual one. While that one is
        not here, what I type on goes under the key my unsent text lies under;
        typing is not refused for a key somebody else has to send."""
        try:
            return usual_key()
        except NOT_OPENED:
            mine = own_text(self.dek_mgr, object_id)
            if mine is None:
                raise
            return mine.dek_id, mine.dek

    @staticmethod
    def _changed_fields(typed: list[dict], held: list[EntryField]) -> list[EntryField]:
        """The fields as the user left them. What the caller does not name of
        a field that was there under the same key stays as it was: the form
        knows its value, not that it is a TOTP seed or what another program
        noted with it."""
        left = list(held)
        fields = []
        for f in typed:
            same = next((h for h in left if h.key == f["key"]), None)
            if same is not None:
                left.remove(same)
                f = {**same.others, **same.to_dict(), **f}
            fields.append(EntryField.from_dict(f))
        return fields

    def read_entry_policy(self, entry_id: str) -> Optional[dict]:
        """AI policy of an entry (no secret fields, not audited), or None."""
        self._require_unlocked()
        row = self._db.fetchone(
            "SELECT id, node_id, encrypted_meta, dek_id, version "
            "FROM entries WHERE id = ? AND is_deleted = 0",
            (entry_id,),
        )
        if row is None:
            return None
        meta = EntryMeta.from_json(
            self._opened(row, self._entry_key, BlobKind.ENTRY_META).text[BlobKind.ENTRY_META])
        return {
            "id": row["id"],
            "node_id": row["node_id"],
            "tier": meta.tier,
            "allowed_actions": meta.allowed_actions,
            "local_root": meta.local_root,
            "max_session_minutes": meta.max_session_minutes,
            "remote_root": meta.remote_root,
        }

    @oplock.writes  # R16-M1: the version read is the one replaced (a pull's apply waits)
    def update_entry(
        self,
        entry_id: str,
        name: Optional[str] = None,
        fields: Optional[list[dict]] = None,
        tier: Optional[int] = None,
        tags: Optional[list[str]] = None,
        ai_read_secret: Optional[bool] = None,
        allowed_actions: Optional[list[str]] = None,
        inherit_tier: bool = False,
        local_root: Optional[str] = None,
        clear_local_root: bool = False,
        max_session_minutes: Optional[int] = None,
        remote_root: Optional[str] = None,
        clear_remote_root: bool = False,
    ) -> None:
        """Update an existing entry.

        ``tier=None`` keeps the current tier; ``inherit_tier=True`` clears an
        explicit tier so the entry inherits it from its folder again.
        ``local_root=None`` keeps the MCP transfer root; ``clear_local_root``
        removes it so the default transfer directory applies again.
        ``remote_root`` / ``clear_remote_root`` work the same way for the
        remote directory SFTP/FTP paths are confined to.
        """
        if clear_local_root and local_root is not None:
            raise ValueError("local_root and clear_local_root are mutually exclusive")
        if clear_remote_root and remote_root is not None:
            raise ValueError("remote_root and clear_remote_root are mutually exclusive")
        if inherit_tier and tier is not None:
            raise ValueError("tier and inherit_tier are mutually exclusive")
        self._require_unlocked()

        self.read_entry(entry_id)
        row = self._db.fetchone(
            "SELECT id, node_id, dek_id, encrypted_meta, encrypted_data, version FROM entries WHERE id = ?",
            (entry_id,),
        )
        node_id = row["node_id"]
        self._require_trusted_node_write(node_id)
        self._require_owner_write(entry_id, node_id)
        new_version = row["version"] + 1
        held, held_data = self._open_entry(row)

        changes = {
            key: value for key, value in (
                ("name", name), ("tags", tags), ("tier", tier), ("ai_read_secret", ai_read_secret),
                ("allowed_actions", allowed_actions), ("local_root", local_root),
                ("max_session_minutes", max_session_minutes), ("remote_root", remote_root),
            ) if value is not None
        }
        for cleared, key in (
            (inherit_tier, "tier"), (clear_local_root, "local_root"), (clear_remote_root, "remote_root")
        ):
            if cleared:
                changes[key] = None
        entry_meta = replace(held, modified_at=int(time.time() * 1000), **changes)
        entry_data = held_data if fields is None else replace(
            held_data, fields=self._changed_fields(fields, held_data.fields))
        require_syncable_entry(entry_meta.to_json(), entry_data.to_json())

        # Create history snapshot before update
        self._create_history_snapshot(entry_id)

        # A tier-2 entry keeps its own DEK; becoming tier 2 creates one, and
        # leaving tier 2 goes back to the folder's (R11-P2-6n), unless that
        # gives it new readers (_key_in_place).
        entry_dek_id = self._tier2_entry_dek(row["dek_id"], entry_meta.tier, node_id)
        own = self._own_entry_dek(row["dek_id"], held.tier, node_id)
        stored_dek_id = entry_dek_id or self._key_in_place(
            row["encrypted_meta"], None if own else row["dek_id"], node_id)
        dek_id_str, dek = self._key_to_type_on(
            entry_id, lambda: self._entry_key({"dek_id": stored_dek_id, "node_id": node_id}))
        if own and dek_id_str == row["dek_id"]:
            stored_dek_id = dek_id_str  # leaves tier 2 once the folder's key is here

        encrypted_meta = encrypt(
            plaintext=entry_meta.to_json(),
            dek=dek,
            dek_id=ulid_to_bytes(dek_id_str),
            object_id=ulid_to_bytes(entry_id),
            version=new_version,
            blob_kind=BlobKind.ENTRY_META,
        )
        encrypted_data = encrypt(
            plaintext=entry_data.to_json(),
            dek=dek,
            dek_id=ulid_to_bytes(dek_id_str),
            object_id=ulid_to_bytes(entry_id),
            version=new_version,
            blob_kind=BlobKind.ENTRY_DATA,
        )

        with self._db.transaction():
            outbox.queue_write(self._db, entry_id)
            self._db.execute(
                "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, "
                "dek_id = ?, version = ? WHERE id = ?",
                (encrypted_meta, encrypted_data, stored_dek_id,
                 new_version, entry_id),
            )
            key_store.keep_opened(self.dek_mgr, dek_id_str)

        # Keep the in-memory index in step: a renamed entry must not stay
        # findable (and listed) under its old name or field keys.
        self._search.remove_entry(entry_id)
        self._search.add_entry(
            entry_id=entry_id,
            node_id=node_id,
            node_path=self._build_node_path(node_id),
            name=entry_meta.name,
            field_keys=[f.key for f in entry_data.fields],
            tags=entry_meta.tags,
        )

        self._audit_log("write", json.dumps({"target": entry_id, "action": "update"}).encode())

    def delete_entry(self, entry_id: str) -> None:
        """Soft-delete an entry (tombstone); vault.trash.restore_entry undoes it."""
        self._require_unlocked()
        row = self._db.fetchone("SELECT node_id FROM entries WHERE id = ?", (entry_id,))
        if row is not None:
            self._require_trusted_node_write(row["node_id"])
            self._require_owner_write(entry_id, row["node_id"], delete=True)
        with self._db.transaction():
            outbox.queue_writes(self._db, "entries", "id = ? AND is_deleted = 0", (entry_id,))
            self._db.execute(
                "UPDATE entries SET is_deleted = 1, version = version + 1 "
                "WHERE id = ? AND is_deleted = 0",
                (entry_id,),
            )
            queued_base.leave_the_queue(self._db)
        self._search.remove_entry(entry_id)
        self._audit_log("delete", json.dumps({"target": entry_id}).encode())

    def _own_entry_dek(self, dek_id: Optional[str], tier: Optional[int], node_id: str) -> bool:
        """An entry DEK is its own when it is a tier-2 DEK, or the entry is
        tier 2 and the DEK is not its folder's."""
        if dek_id is None:
            return False
        dek_row = self._db.fetchone("SELECT scope FROM deks WHERE id = ?", (dek_id,))
        node_row = self._db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node_id,))
        return dek_row is not None and (
            dek_row["scope"] == "tier2"
            or (tier == 2 and (node_row is None or node_row["dek_id"] != dek_id))
        )

    def _tier2_entry_dek(
        self, dek_id: Optional[str], tier: Optional[int], node_id: str
    ) -> Optional[str]:
        """Own DEK of a tier-2 entry (spec 2.3), created when it has none yet.

        None for any other entry: a tier-1 entry is under its folder's key,
        also one that was tier 2 (R11-P2-6n: it kept its own key).
        """
        if tier != 2:
            return None
        self._refuse_tier2_in_team_folder(node_id)
        if self._own_entry_dek(dek_id, tier, node_id):
            return dek_id
        new_dek_id, _ = self.dek_mgr.create_dek("tier2", node_id)
        return new_dek_id

    def _refuse_tier2_in_team_folder(self, node_id: str) -> None:
        """TL7 (docs/DESIGN_TEAM_LOG.md §10): a tier-2 entry's own key is not in
        the team log, so in a team folder nobody else could read it and the
        server refuses it. It goes into a folder of its own key instead."""
        team = self._team_for(node_id)
        if team is None:
            return
        current: Optional[str] = node_id
        for _ in range(64):
            if current is None:
                return
            if teamlog.is_team_folder(team, current):
                raise ValueError(
                    "A tier-2 entry cannot be in a shared team folder (its own key is not "
                    "in the team log). Keep it in a separate folder with its own key: "
                    "your personal folder, or a new team folder shared with whoever may read it."
                )
            row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (current,))
            current = row["parent_id"] if row else None

    @oplock.writes  # R16-M1: the version read is the one replaced (a pull's apply waits)
    def move_entry(self, entry_id: str, new_node_id: str) -> None:
        """Move an entry to a different folder with re-encryption.

        Creates a history snapshot, re-encrypts meta+data with the new
        folder's DEK, and updates node_id.  All inside a transaction.
        """
        self._require_unlocked()

        self.read_entry(entry_id)
        row = self._db.fetchone(
            "SELECT id, node_id, dek_id, encrypted_meta, encrypted_data, version FROM entries WHERE id = ?",
            (entry_id,),
        )
        if row is None:
            raise KeyError(f"Entry not found: {entry_id}")

        old_node_id = row["node_id"]
        self._require_trusted_node_write(old_node_id)
        self._require_trusted_node_write(new_node_id)
        self._require_owner_write(entry_id, old_node_id)
        if old_node_id == new_node_id and not self._sealed_elsewhere(header_key(row["encrypted_meta"]), new_node_id):
            return  # No-op
        self._require_within_depth(new_node_id)

        new_version = row["version"] + 1
        held, entry_data = self._open_entry(row)
        entry_meta = replace(held, modified_at=int(time.time() * 1000))

        self._db.begin()
        try:
            # A tier-2 entry keeps (or gets) its own DEK; the rest take the
            # new folder's DEK.
            entry_dek_id = self._tier2_entry_dek(row["dek_id"], entry_meta.tier, new_node_id)
            if entry_dek_id is not None:
                new_dek_id, new_dek = entry_dek_id, self.dek_mgr.unlock_dek(entry_dek_id)
            else:
                new_dek_id, new_dek = self.dek_mgr.get_dek_for_node(new_node_id)

            # Create history snapshot before move
            self._create_history_snapshot(entry_id)

            encrypted_meta = encrypt(
                plaintext=entry_meta.to_json(),
                dek=new_dek,
                dek_id=ulid_to_bytes(new_dek_id),
                object_id=ulid_to_bytes(entry_id),
                version=new_version,
                blob_kind=BlobKind.ENTRY_META,
            )
            encrypted_data = encrypt(
                plaintext=entry_data.to_json(),
                dek=new_dek,
                dek_id=ulid_to_bytes(new_dek_id),
                object_id=ulid_to_bytes(entry_id),
                version=new_version,
                blob_kind=BlobKind.ENTRY_DATA,
            )

            outbox.queue_write(self._db, entry_id)
            self._db.execute(
                "UPDATE entries SET node_id = ?, encrypted_meta = ?, "
                "encrypted_data = ?, dek_id = ?, version = ? "
                "WHERE id = ?",
                (new_node_id, encrypted_meta, encrypted_data, entry_dek_id,
                 new_version, entry_id),
            )
            key_store.keep_opened(self.dek_mgr, new_dek_id)

            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

        # Update search index
        node_path = self._build_node_path(new_node_id)
        self._search.remove_entry(entry_id)
        self._search.add_entry(
            entry_id=entry_id,
            node_id=new_node_id,
            node_path=node_path,
            name=entry_meta.name,
            field_keys=[f.key for f in entry_data.fields],
            tags=entry_meta.tags,
        )

        self._audit_log(
            "move",
            json.dumps({"target": entry_id, "from": old_node_id, "to": new_node_id}).encode(),
        )

    @oplock.writes  # R16-M1: the version read is the one replaced (a pull's apply waits)
    def move_node(self, node_id: str, new_parent_id: str) -> None:
        """Move a folder node to a new parent with re-encryption.

        Re-encrypts the node's meta with the new parent's DEK and
        re-encrypts all entries in the node with the node's own DEK
        (which doesn't change — entries already use the node's DEK).
        The node meta is encrypted with the *parent's* DEK per spec,
        so only the meta blob needs re-encryption.
        """
        self._require_unlocked()

        row = self._db.fetchone(
            "SELECT parent_id, encrypted_meta, dek_id, version FROM nodes WHERE id = ?",
            (node_id,),
        )
        if row is None:
            raise KeyError(f"Node not found: {node_id}")

        old_parent_id = row["parent_id"]
        self._require_trusted_node_write(node_id)
        self._require_trusted_node_write(new_parent_id)
        self._require_owner_write(node_id, node_id)
        name_key = header_key(row["encrypted_meta"])
        own_key = self._db.fetchone("SELECT 1 FROM deks WHERE id = ? AND node_id = ?", (name_key, node_id))
        if old_parent_id == new_parent_id and (own_key or not self._sealed_elsewhere(name_key, new_parent_id)):
            return  # No-op

        # Prevent moving a node into itself or a descendant
        if self._is_descendant(new_parent_id, node_id):
            raise ValueError("Cannot move a folder into its own descendant")
        self._require_within_depth(new_parent_id, self._levels_below(node_id))

        # Decrypt meta with old parent's DEK (a personal root: its own)
        meta_dek_id, meta_dek = self._node_meta_dek({**dict(row), "id": node_id})
        meta = self._open_node({**dict(row), "id": node_id})

        # Re-encrypt meta with new parent's DEK; a personal root keeps its own.
        # (a personal root is top-level since TL7: no old parent)
        old_parent_dek_id = self.dek_mgr.get_dek_for_node(old_parent_id)[0] if old_parent_id else None
        if meta_dek_id != old_parent_dek_id and not self._sealed_elsewhere(meta_dek_id, old_parent_id):
            new_parent_dek_id, new_parent_dek = meta_dek_id, meta_dek
        else:
            new_parent_dek_id, new_parent_dek = self.dek_mgr.get_dek_for_node(new_parent_id)
        new_version = row["version"] + 1

        # Review 1141a20 (R9-E, M-DESK4): the subtree takes the target's key.
        # Only the name was resealed: out of the personal tree the folder's
        # items stayed under the owner's personal key nobody else holds, into
        # it under the team key every member of the old folder holds.
        changes = {}
        if old_parent_id is not None:  # a personal root keeps its own key
            roots = set(personal_root_ids(self._db, self.dek_mgr))
            into_personal = in_personal_tree(self._db, new_parent_id, roots)
            team = self._team_for(new_parent_id)
            changes = moved_subtree_keys(
                self._db, node_id, self.dek_mgr.get_dek_for_node(new_parent_id)[0], into_personal,
                team.dek_index if team_folder_at_or_above(self._db, team, new_parent_id) else None,
            )
            self._refuse_move_across_team_keys(node_id, new_parent_id, into_personal)

        encrypted_meta = encrypt(
            plaintext=meta.to_json(),
            dek=new_parent_dek,
            dek_id=ulid_to_bytes(new_parent_dek_id),
            object_id=ulid_to_bytes(node_id),
            version=new_version,
            blob_kind=BlobKind.NODE_META,
        )

        with self._db.transaction():
            outbox.queue_write(self._db, node_id)
            self._db.execute(
                "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, "
                "version = ? WHERE id = ?",
                (new_parent_id, encrypted_meta, new_version, node_id),
            )
            key_store.keep_opened(self.dek_mgr, new_parent_dek_id)
            log = confirmed_team(self._db)
            to_others = moved_to_others(self._db, log, node_id, old_parent_id, name_key)
            changes = without_what_waits(
                self._db, self.dek_mgr, changes, for_the_sender(self._db, self.dek_mgr) - {node_id, *to_others})
            reseal_moved_subtree(self._db, self.dek_mgr, node_id, changes, typed_too=True)
            take_strays_along(self._db, self.dek_mgr, log, node_id, to_others)
        # Every item below has a new path and maybe a new key (R11-P2-6m).
        self._rebuild_search_index()

        self._audit_log(
            "move",
            json.dumps({"target": node_id, "from": old_parent_id, "to": new_parent_id}).encode(),
        )

    def _refuse_move_across_team_keys(
        self, node_id: str, new_parent_id: str, into_personal: bool
    ) -> None:
        """A team folder of the log cannot go into a personal tree (its items
        would leave its key the log names), and a tier-2 item's own key cannot
        go into a team folder (``_refuse_tier2_in_team_folder``)."""
        subtree = [r["id"] for r in self._db.fetchall(
            "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT n.id FROM nodes n JOIN t ON n.parent_id = t.id) "
            "SELECT id FROM t", (node_id,)
        )]
        team = self._team_for(node_id, new_parent_id)
        if into_personal and team is not None and any(teamlog.is_team_folder(team, n) for n in subtree):
            raise ValueError(
                "A team folder cannot go into a personal folder; its members would lose it. "
                "Move its items instead, or remove the members first."
            )
        marks = ",".join("?" * len(subtree))
        if self._db.fetchone(
            f"SELECT 1 FROM entries e JOIN deks d ON d.id = e.dek_id "
            f"WHERE e.node_id IN ({marks}) AND d.scope = 'tier2'", tuple(subtree)
        ):
            self._refuse_tier2_in_team_folder(new_parent_id)

    def _refuse_team_grant_over_tier2(self, node_id: str) -> None:
        """TL7, as a move (above): with a team log, a grant makes the folder a
        team folder, and a tier-2 item below it keeps a key the log does not
        name. R16-Z deep run on b20ece6: the devices that held it showed it,
        the member and a new sign-in of the page (which judge by the log) did
        not. It moves out first."""
        if self._team_for(node_id) is None:
            return
        if self._db.fetchone(
            "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT n.id FROM nodes n JOIN t ON n.parent_id = t.id) "
            "SELECT 1 FROM entries e JOIN deks d ON d.id = e.dek_id "
            "WHERE e.node_id IN (SELECT id FROM t) AND e.is_deleted = 0 AND d.scope = 'tier2'",
            (node_id,),
        ):
            raise ValueError(
                "This folder holds a tier-2 entry, whose own key is not in the team log: shared, "
                "nobody else could read it. Move it to a folder of its own first."
            )

    def _require_within_depth(self, folder_id: str, below: int = 0) -> None:
        """Review 12 of d70aba5: every client refuses a folder or item with
        MAX_FOLDERS_ABOVE folders or more above it (core authority.rs,
        R11-P1-1). One put in `folder_id`, with `below` more levels under it,
        must stay within that, or this device keeps what the others refuse."""
        above, current, seen = 0, folder_id, set()
        while current and current not in seen and above + below < MAX_FOLDERS_ABOVE:
            seen.add(current)
            above += 1
            row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (current,))
            current = row["parent_id"] if row else None
        if above + below >= MAX_FOLDERS_ABOVE:
            raise ValueError(
                f"Too deep: the other devices refuse a folder or item with {MAX_FOLDERS_ABOVE} "
                "folders or more above it."
            )

    def _levels_below(self, node_id: str) -> int:
        """How many levels of folders and items lie under `node_id` (0: none)."""
        levels, layer, seen = 0, [node_id], {node_id}
        while layer and levels <= MAX_FOLDERS_ABOVE:
            marks = ",".join("?" * len(layer))
            entries = self._db.fetchone(
                f"SELECT 1 FROM entries WHERE is_deleted = 0 AND node_id IN ({marks}) LIMIT 1", tuple(layer),
            )
            children = [
                r["id"] for r in self._db.fetchall(
                    f"SELECT id FROM nodes WHERE is_deleted = 0 AND parent_id IN ({marks})", tuple(layer),
                ) if r["id"] not in seen
            ]
            if not children and entries is None:
                break
            levels += 1
            seen.update(children)
            layer = children
        return levels

    def _is_descendant(self, candidate_id: str, ancestor_id: str) -> bool:
        """Check if candidate_id is a descendant of (or equal to) ancestor_id."""
        current = candidate_id
        seen: set[str] = set()  # R16-Z SM22: a parent cycle ends the walk
        while current and current not in seen:
            if current == ancestor_id:
                return True
            seen.add(current)
            row = self._db.fetchone(
                "SELECT parent_id FROM nodes WHERE id = ?", (current,)
            )
            if row is None:
                break
            current = row["parent_id"]
        return False

    def list_entries(self, node_id: str, closed: bool = False) -> list[dict]:
        """List entries in a node (decrypted meta only, values on-demand).

        ``closed``: with those that do not open here, for a person to see that
        they are there (_shown_closed). Who goes on to read what is listed, an
        AI agent above all, gets what opens. In a folder that does not open
        they stay out: its own line says so for all of them."""
        self._require_unlocked()
        found = [entry for place in self._same_place(node_id) for entry in self._entries_in(place, closed)]
        return sorted(found, key=lambda x: x["name"].lower())

    def _entries_in(self, node_id: str, closed: bool) -> list[dict]:
        rows = self._db.fetchall(
            "SELECT id, node_id, encrypted_meta, dek_id, version "
            "FROM entries WHERE node_id = ? AND is_deleted = 0",
            (node_id,),
        )

        folder, missing = None, None
        try:
            folder = self.dek_mgr.get_dek_for_node(node_id)
        except NOT_OPENED as exc:  # SPEC G4: why_closed says it
            missing = exc  # what has a key of its own in there still opens, and what I typed and did not send yet

        def usual_key(row) -> tuple[str, bytearray]:
            if row["dek_id"] is None and missing is not None:
                raise missing
            return folder if row["dek_id"] is None else self._entry_key(row)

        results = []
        for row in rows:
            try:
                meta = EntryMeta.from_json(
                    self._opened(row, usual_key, BlobKind.ENTRY_META).text[BlobKind.ENTRY_META])
                results.append({
                    "id": row["id"],
                    "node_id": row["node_id"],
                    "name": meta.name,
                    "tier": meta.tier,
                    "tags": meta.tags,
                    "ai_read_secret": meta.ai_read_secret,
                })
            except Exception:
                if closed and missing is None and self._shown_closed(row, node_id):
                    results.append({
                        "id": row["id"], "node_id": row["node_id"], "name": _sealed_item_name(row["id"]),
                        "tier": None, "tags": [], "ai_read_secret": None,
                    })
        return results

    def _same_place(self, folder_id: str) -> list[str]:
        """``folder_id``; for the root also the account's other roots. A device
        that got the root's key in a copy that does not open made a root of its
        own; once the key opened, all below the first one was out of sight.
        And every deleted folder with something in it that is not deleted:
        somebody put it there while another device deleted the folder. It
        stands where a pull hangs it once the server forgets that folder
        (_reattach_orphans)."""
        if folder_id != self._db.get_meta("root_node_id"):
            return [folder_id]
        left = self._db.fetchall(
            "SELECT id FROM nodes f WHERE is_deleted = 1 AND ("
            "EXISTS (SELECT 1 FROM entries e WHERE e.node_id = f.id AND e.is_deleted = 0) "
            "OR EXISTS (SELECT 1 FROM nodes n WHERE n.parent_id = f.id AND n.is_deleted = 0)) ORDER BY id")
        return [folder_id, *(row["id"] for row in left), *(row["id"] for row in self._db.fetchall(
            "SELECT n.id FROM nodes n JOIN deks d ON d.id = n.dek_id AND d.scope = 'root' "
            "WHERE n.parent_id IS NULL AND n.is_deleted = 0 AND n.id != ? ORDER BY n.id", (folder_id,))
            if not (self.does_not_open(row["id"]) or is_personal_root(self._db, self.dek_mgr, row["id"])))]

    def get_field_value(self, entry_id: str, field_key: str) -> Optional[str]:
        """Get a single field value from an entry (on-demand decryption)."""
        entry = self.read_entry(entry_id)
        for f in entry["fields"]:
            if f["key"] == field_key:
                return f["value"]
        return None

    # ── Search ──

    def search(self, query: str) -> list[dict]:
        """Search entries by name, field keys, tags."""
        self._require_unlocked()
        results = self._search.search(query)
        return [
            {
                "entry_id": r.entry_id,
                "node_id": r.node_id,
                "name": r.name,
                "path": r.node_path,
            }
            for r in results
        ]

    def deep_search(self, query: str) -> list[dict]:
        """Search in decrypted field VALUES (opt-in, spec 5.4).

        Processes entries in batches of 100 to avoid loading entire
        vault into memory at once.  Results are session-only — values
        are never added to the FTS index.
        """
        self._require_unlocked()

        if not query.strip():
            return []

        query_lower = query.strip().lower()
        query_tokens = query_lower.split()

        # First, get standard search results
        standard = self.search(query)
        seen_ids = {r["entry_id"] for r in standard}
        results = list(standard)

        # Batch-scan all entries for value matches
        rows = self._db.fetchall(
            "SELECT id, node_id, encrypted_meta, encrypted_data, dek_id, version "
            "FROM entries WHERE is_deleted = 0"
        )

        BATCH_SIZE = 100
        for batch_start in range(0, len(rows), BATCH_SIZE):
            batch = rows[batch_start : batch_start + BATCH_SIZE]
            for row in batch:
                entry_id = row["id"]
                if entry_id in seen_ids:
                    continue

                try:
                    meta, data = self._open_entry(row)

                    # Check if any field value matches all query tokens
                    matched_field = None
                    for field in data.fields:
                        val_lower = field.value.lower()
                        if all(t in val_lower for t in query_tokens):
                            matched_field = field.key
                            break

                    if matched_field:
                        node_path = self._build_node_path(row["node_id"])
                        results.append({
                            "entry_id": entry_id,
                            "node_id": row["node_id"],
                            "name": meta.name,
                            "path": node_path,
                            "matched_field": matched_field,
                        })
                        seen_ids.add(entry_id)

                except Exception:
                    continue

        return results

    # ── Path resolution ──

    def resolve_path(self, path: str) -> tuple[Optional[str], Optional[str]]:
        """Resolve a path like 'servers/hetzner/ssh' to (node_id, entry_name).

        Returns (node_id, None) for folder paths or (node_id, entry_name) for entry paths.
        """
        self._require_unlocked()
        parts = [p for p in path.strip("/").split("/") if p]
        if not parts:
            return self._db.get_meta("root_node_id"), None

        current_id = self._db.get_meta("root_node_id")

        for i, part in enumerate(parts):
            # Try to find a child node with this name
            children = self.list_nodes(current_id)
            found = False
            for child in children:
                if child["name"].lower() == part.lower():
                    current_id = child["id"]
                    found = True
                    break

            if not found:
                # Check if it's an entry name (last part)
                if i == len(parts) - 1:
                    entries = self.list_entries(current_id)
                    for entry in entries:
                        if entry["name"].lower() == part.lower():
                            return current_id, entry["name"]
                    return current_id, part  # Return as potential entry name
                return None, None

        return current_id, None

    def find_entry_by_path(self, path: str) -> Optional[dict]:
        """Find an entry by full path (e.g. 'servers/hetzner/SSH Access')."""
        self._require_unlocked()
        parts = [p for p in path.strip("/").split("/") if p]
        if not parts:
            return None

        entry_name = parts[-1]
        folder_path = "/".join(parts[:-1])

        if folder_path:
            node_id, _ = self.resolve_path(folder_path)
        else:
            node_id = self._db.get_meta("root_node_id")

        if node_id is None:
            return None

        entries = self.list_entries(node_id)
        for entry in entries:
            if entry["name"].lower() == entry_name.lower():
                return self.read_entry(entry["id"])

        return None

    # ── Server identity ──

    @oplock.held
    def rebind_server_identity(
        self, server_user_id: str, server_keypair: KeyPair | None = None
    ) -> None:
        """Bind the local identity to the server-assigned user_id.

        ``encrypted_keypair`` is AAD-bound to ``user_id``, so the keypair must
        be re-wrapped under the current KEK whenever the id changes; otherwise
        the next unlock fails with "Wrong master password" and the keypair
        uploaded to the server is unreadable on every other client. When
        ``server_keypair`` is given (account recovery), it replaces the local
        keypair so this device uses the account's canonical identity.
        """
        self._require_unlocked()
        if not server_user_id:
            raise ValueError("Server did not return a user id")
        if server_user_id == self._db.get_meta("user_id") and server_keypair is None:
            return
        keypair = server_keypair or self.keypair
        from ..crypto.aead import encrypt_keypair_wrap

        # Review 7c10379 (R7-H): checked and wrapped before the transaction, a
        # password change committed in between was overwritten by a wrap
        # under the old KEK and neither password unlocked the vault. The
        # write lock is held from the check to the commit.
        with self._db.transaction(immediate=True):
            # Review 7c10379: a process whose KEK the password moved past wrapped
            # the keypair under it with the new kek_dek_id; no password opened it.
            kek_dek_id = self.dek_mgr._wrapping_kek_id()
            # R1 (review C6): what the identity held here opens is kept before
            # another identity replaces it (an envelope to it opens nothing after).
            key_store.keep_before_identity_change(self._db, self.dek_mgr)
            if (server_user_id == self._user_id and self.keypair.confirmed_genesis is not None
                    and keypair.confirmed_genesis is None):
                raise RuntimeError("The recovered account keypair is missing this device's authenticated anchor.")
            if server_user_id == self._user_id and keypair is not self.keypair:
                from ..crypto.aead import merge_pre_anchor

                keypair.pre_anchor = merge_pre_anchor(keypair.pre_anchor, self._known_pre_anchor())
            import_account_anchor(self._db, keypair)
            kp_data = keypair.serialize_private()
            try:
                encrypted_kp = encrypt_keypair_wrap(
                    keypair_data=kp_data,
                    kek=self.dek_mgr._kek,
                    kek_dek_id=ulid_to_bytes(kek_dek_id),
                    user_object_id=ulid_to_bytes(server_user_id),
                )
            finally:
                kp_data[:] = b"\x00" * len(kp_data)

            old_user_id = self._db.get_meta("user_id")
            if server_keypair is not None and old_user_id != server_user_id:
                self._db.set_meta(pending_states.JOINED_UNPULLED, "1")
            elif server_keypair is None and not pending_states.has_server(self._db):
                # A new account there: it starts at epoch 0 with the keys held now,
                # whatever changes this vault made before it had a server.
                self._adopt_key_epoch(0)
            AuditLog(self._db).reattribute_unpushed(
                old_user_id, server_user_id, keypair.to_nacl_signing_key()
            )
            self._db.set_meta("encrypted_keypair", encrypted_kp.hex())
            self._db.set_meta("user_id", server_user_id)
            self._db.set_meta("signing_pk", keypair.signing_pk.hex())
            self._db.set_meta("encryption_pk", keypair.encryption_pk.hex())

        if server_keypair is not None and server_keypair is not self._keypair:
            if self._keypair is not None:
                self._keypair.zeroize()
            self._keypair = server_keypair
        self._user_id = server_user_id

    def bind_taken_over_identity(
        self, server_user_id: str, server_keypair: KeyPair, log_named: Optional[bytearray]
    ) -> None:
        """The account keypair the server holds (org recovery, another device's
        rotation) replaces this device's, as the end of a takeover of rotated
        key material: run as adopt_account_kek's ``before_commit``.

        Review c02cc47 R17-N5: run after the takeover had committed, a refusal
        here (an anchor naming another team log, a keypair without this
        device's anchor) left the server's epoch and KEK taken and this
        device's unsent rotation ended, without the server's keys: neither
        logged in (401)."""
        if log_named is not None:
            # R15 (goal #429): the log names the keys held here, not the
            # new ones; they link them (continue_identity_in_log).
            keep_identity_continuation(self._db, self.dek_mgr._kek, server_user_id, bytes(log_named))
        self.rebind_server_identity(server_user_id, server_keypair)

    @oplock.held
    def adopt_account_kek(
        self,
        account_kek: bytes | bytearray,
        salt: bytes,
        params: Argon2Params,
        key_epoch: int | None = None,
        connect_snapshot: Optional[Path] = None,
        before_commit: Optional[Callable[[], None]] = None,
        way_back: Optional[Path] = None,
    ) -> None:
        """Switch this device to the account KEK after Path B recovery.

        DEKs pushed by the account's other devices are wrapped under the KEK
        derived from the server-held salt. A device created with its own salt
        could never open them, so its local DEKs are re-wrapped under the
        account KEK and future unlocks derive it from the account salt.

        ``key_epoch`` is the server's epoch of that key material: the device
        now holds it, so it takes the epoch over.
        ``connect_snapshot``: the 'server-connect' snapshot of this connect;
        it stays as the way back from the connect (review 7c10379).
        ``before_commit``: the rest of the takeover, in the same transaction
        (review c02cc47 R17-N5: the binding to the server's keypair refused
        after the epoch, the KEK and the end of an unsent rotation were
        committed, and the device had neither); it raising undoes it all.
        ``way_back``: the snapshot from before a change made on this device;
        it opens with the password before it and stays until the new one has
        opened the vault once.
        """
        self._require_unlocked()
        # Review 7c10379: an outdated KEK equal to the account's took the
        # server epoch over for a vault whose DEKs it no longer wraps.
        self.dek_mgr._wrapping_kek_id()
        if len(account_kek) != 32:
            raise ValueError("Account KEK must be 32 bytes")
        old_kek = self.dek_mgr._kek
        old_kek_dek_id = self.dek_mgr.kek_dek_id
        if compare_digest(bytes(old_kek), bytes(account_kek)):
            if key_epoch is not None or before_commit is not None:
                with self._db.transaction(immediate=True):
                    if key_epoch is not None:
                        self._adopt_key_epoch(key_epoch)
                    if before_commit is not None:
                        before_commit()
            return
        new_kek = bytearray(account_kek)
        recovery_wrap = self._org_recovery_wrap(new_kek)
        left_history = None
        if self.keypair.confirmed_genesis is None:
            from ..crypto.aead import add_pre_anchor

            # Capability run 273: the state left here opened keys without the anchor.
            old_params = Argon2Params.from_dict(self._db.get_meta_json("argon2_params"))
            left_history = add_pre_anchor(
                self._known_pre_anchor(), bytes.fromhex(self._db.get_meta("argon2_salt")),
                old_params.time_cost, old_params.memory_cost, old_params.parallelism, old_kek,
            )
        self._db.begin()
        try:
            # R1 (d11-saq2 C): first, what the KEK and identity held here open.
            key_store.keep_before_identity_change(self._db, self.dek_mgr)
            if left_history is not None:
                self._db.set_meta(PRE_ANCHOR_HISTORY_META, left_history.hex())
            if key_epoch is not None:
                self._adopt_key_epoch(key_epoch)
            # With a server epoch the server already holds this rotation and
            # its DEK versions; rival local versions would conflict with them.
            self.dek_mgr.rewrap_all_deks(new_kek, bump_version=key_epoch is None)
            from ..crypto.aead import encrypt_keypair_wrap

            kp_data = self.keypair.serialize_private()
            try:
                encrypted_kp = encrypt_keypair_wrap(
                    keypair_data=kp_data,
                    kek=new_kek,
                    kek_dek_id=ulid_to_bytes(self.dek_mgr.kek_dek_id),
                    user_object_id=ulid_to_bytes(self._db.get_meta("user_id")),
                )
            finally:
                kp_data[:] = b"\x00" * len(kp_data)
            self._db.set_meta("encrypted_keypair", encrypted_kp.hex())
            self._db.set_meta("argon2_salt", salt.hex())
            self._db.set_meta_json("argon2_params", params.to_dict())
            # Org recovery wraps the KEK itself: left under the old one it
            # would recover a KEK that opens nothing (lockout review #3).
            if recovery_wrap is not None:
                self._db.set_meta("org_recovery_wrapped_kek", recovery_wrap.hex())
                self._db.set_meta("org_recovery_stale", "0")
            elif self._db.get_meta("org_recovery_pk"):
                self._db.set_meta("org_recovery_stale", "1")
            # The wrap for the server opens the KEK left now: the shares are
            # printed again for the server (or their new wrap comes with this change).
            self._db.execute("DELETE FROM vault_meta WHERE key = ?", (SERVER_WRAP_META,))
            if before_commit is not None:
                before_commit()
            self._db.commit()
        except BaseException:
            self._db.rollback()
            self.dek_mgr._kek = old_kek
            self.dek_mgr._kek_dek_id = old_kek_dek_id
            new_kek[:] = b"\x00" * len(new_kek)
            raise
        self._reseal_unsent_copies(old_kek)
        old_kek[:] = b"\x00" * len(old_kek)
        if way_back is None and connect_snapshot is None:
            # Review 8595ec1: the snapshots of the old password go below; one
            # under the password taken over keeps a way back.
            try:
                take_snapshot(self._db, "password-adopted")
            except SnapshotError as exc:  # the takeover is done; never undo it here
                logger.warning("No snapshot under the adopted password: %s", exc)
        self._drop_old_password_snapshots(way_back, keep=connect_snapshot)

    def _reseal_unsent_copies(self, old_kek: bytearray) -> None:
        """The copies of the work a full resync set aside open with the
        vault's KEK now (R12-N6); a failure never undoes the change."""
        meta = {
            key: self._db.get_meta(key)
            for key in ("argon2_salt", "argon2_params", "org_recovery_wrapped_kek", "org_recovery_stale")
        }
        try:
            left = reseal_unsent_copies(self._db.path.parent, old_kek, self.dek_mgr._kek, meta)
        except Exception as exc:
            logger.warning("The copies of unsent work were not sealed again: %s", exc)
            return
        for name in left:
            logger.warning("%s opens with an earlier password; it is kept ('sezam status')", name)

    def _drop_old_password_snapshots(
        self, spare: Optional[Path], keep: Optional[Path] = None
    ) -> None:
        """After the vault's password changed: no snapshot opens with the old one,
        unless something here opens with none ('sezam status' names both).

        ``spare`` (taken by the change) stays until the new password has
        opened the vault once (``unlock``), as a way back from a mistyped one.
        ``keep`` stays until a later password change.
        """
        vault_dir = self._db.path.parent
        kept = spare or keep
        try:
            if self._content_is_closed():
                return  # SPEC G4: such a copy may be the last one that opens what this vault does not
            drop_snapshots_of_other_passwords(
                vault_dir, self._db.get_meta("argon2_salt"), kept.name if kept else None, unsent=False
            )
            if spare is not None:
                self._db.set_meta(KEY_CHANGE_SNAPSHOT_META, spare.name)
        except Exception as exc:  # the change itself is done; never undo it here
            logger.warning("Snapshots of the old password were not removed: %s", exc)

    def _drop_key_change_snapshot(self) -> None:
        name = self._db.get_meta(KEY_CHANGE_SNAPSHOT_META)
        if not name:
            return
        try:
            if self._content_is_closed():
                return  # as above
            drop_snapshot_of_other_password(
                self._db.path.parent, name, self._db.get_meta("argon2_salt")
            )
            self._db.execute("DELETE FROM vault_meta WHERE key = ?", (KEY_CHANGE_SNAPSHOT_META,))
        except Exception as exc:
            logger.warning("The snapshot of the old password was not removed: %s", exc)

    def _org_recovery_wrap(self, kek: bytes | bytearray) -> Optional[bytes]:
        """``kek`` sealed to the configured org recovery key, or None."""
        recovery_pk_hex = self._db.get_meta("org_recovery_pk")
        if not recovery_pk_hex or not self._db.get_meta("org_recovery_wrapped_kek"):
            return None
        from nacl.public import PublicKey, SealedBox

        try:
            recovery_pk = PublicKey(bytes.fromhex(recovery_pk_hex))
        except (ValueError, TypeError):
            return None
        return SealedBox(recovery_pk).encrypt(bytes(kek))

    def _adopt_key_epoch(self, key_epoch: int) -> None:
        if key_epoch < 0:
            raise ValueError("Invalid server key epoch")
        self._db.set_meta("key_epoch", str(key_epoch))
        pending_states.set_last_pushed_key_epoch(self._db, key_epoch)
        # The epoch is now the server's key material, not what this device sent.
        self._db.execute("DELETE FROM vault_meta WHERE key = 'server_key_material_hash'")
        pending_states.drop_old_change(self._db)

    def current_auth_proof(self, password: str) -> bytearray:
        """Auth proof of this vault's password (raises ValueError if wrong).

        The server holds the proof of the account password; when this vault
        is in sync it is the same password and salt.
        """
        self._require_unlocked()
        # Review 7c10379: an outdated KEK took the new password for a wrong one.
        self.dek_mgr._wrapping_kek_id()
        from ..crypto.kdf import password_forms

        params = Argon2Params.from_dict(self._db.get_meta_json("argon2_params"))
        salt = bytes.fromhex(self._db.get_meta("argon2_salt"))
        for form in password_forms(password):
            kek, proof = derive_kek_and_proof(form, salt, params, exact=True)
            try:
                if compare_digest(kek, self.dek_mgr._kek):
                    return proof
            finally:
                kek[:] = b"\x00" * len(kek)
            proof[:] = b"\x00" * len(proof)
        raise ValueError("Wrong master password")

    # ── Change password (spec 9.1) ──

    def _known_pre_anchor(self) -> bytes:
        """The anchored bundle's pre-anchor states plus those this device left."""
        from ..crypto.aead import merge_pre_anchor

        history = self._db.get_meta(PRE_ANCHOR_HISTORY_META)
        return merge_pre_anchor(self._keypair.pre_anchor, bytes.fromhex(history) if history else b"")

    @oplock.held
    def change_password(
        self, old_password: str, new_password: str, new_params: Argon2Params | None = None,
    ) -> None:
        """Change the master password (or, with the same one, the KDF params)
        of a vault without a server, in one local transaction.

        With a server the account's password is the server's too: it changes
        there or not at all (SyncClient.change_password). Changed here alone,
        this device would seal its keys under a password no other device has.
        """
        self._require_unlocked()
        if pending_states.has_server(self._db):
            raise ValueError("The password of a vault with a server changes on the server (SyncClient.change_password)")
        # Review e4cd15a (low): only a NEW password is checked. A KDF upgrade
        # keeps the current one, which may predate the rule.
        if new_password != old_password:
            require_usable_password(new_password)
        proof = self.current_auth_proof(old_password)  # ValueError: not the current one
        proof[:] = bytes(len(proof))
        self._set_local_password(
            new_password, take_snapshot(self._db, "kdf-upgrade" if new_params is not None else "change-password"),
            new_params, keeps_password=new_password == old_password)

    def _set_local_password(
        self, new_password: str, way_back: Path, new_params: Argon2Params | None = None, *,
        keeps_password: bool = False,
    ) -> None:
        """A new KEK for a vault without a server, in one local transaction."""
        from ..crypto.aead import password_reopens_pre_anchor

        if (
            not keeps_password and publishable_anchor(self._db, self._user_id, self.keypair) is not None
            and password_reopens_pre_anchor(new_password, self._known_pre_anchor())
        ):
            raise ValueError(PRE_ANCHOR_PASSWORD_REFUSED)  # capability runs 269, 273
        params = new_params or Argon2Params.from_dict(self._db.get_meta_json("argon2_params"))
        salt = generate_salt()
        kek, proof = derive_kek_and_proof(new_password, salt, params)
        proof[:] = bytes(len(proof))
        try:
            self.adopt_account_kek(kek, salt, params, way_back=way_back)
        finally:
            kek[:] = bytes(len(kek))

    # ── Org recovery (Shamir, spec 9.4) ──

    def org_recovery_configured(self) -> bool:
        return bool(self._db.get_meta("org_recovery_pk"))

    def new_org_recovery(self, threshold: int, shares: int) -> NewShares:
        """A new recovery secret, split into ``shares`` of which ``threshold``
        rebuild it, and what it locks: held in memory, nothing is written."""
        self._require_unlocked()
        # Review 7c10379: the shares of a process with an outdated KEK
        # restored a key the vault no longer has.
        self.dek_mgr._wrapping_kek_id()
        from nacl.public import SealedBox
        from nacl.utils import random as random_bytes

        from ..crypto.shamir import split_secret

        # R16-L4: the shares carry a secret each key is derived from (version 2).
        secret = bytearray(random_bytes(32))
        try:
            box_pk = org_recovery_box_key(secret).public_key
            return NewShares(
                shares=split_secret(bytes(secret), threshold, shares), recovery_pk=bytes(box_pk).hex(),
                wrapped_kek=SealedBox(box_pk).encrypt(bytes(self.dek_mgr._kek)).hex(),
                # What the server keeps (review e4cd15a #1): the key it checks the
                # reset's proof against, with a web-format blob of the KEK.
                server_blob={
                    "wrapped_kek": org_recovery_server_wrap(self.dek_mgr._kek, secret).hex(),
                    "recovery_signing_pk": bytes(org_recovery_signing_key(secret).verify_key).hex(),
                    "threshold": threshold, "total_shares": shares,
                    "key_epoch": int(self._db.get_meta("key_epoch") or "0"),
                },
            )
        finally:
            secret[:] = bytes(len(secret))

    @oplock.held
    def keep_org_recovery(self, new: NewShares) -> None:
        """This vault's shares are ``new`` from now on (the server has them, or
        there is none): the wrap they open here, and the one for a server or
        team log that has none yet (org_recovery_after_connect, anchor_org_recovery)."""
        blob = new.server_blob
        with self._db.transaction(immediate=True):
            self._db.set_meta_json(SERVER_WRAP_META, blob)
            self._db.set_meta("org_recovery_pk", new.recovery_pk)
            self._db.set_meta("org_recovery_signing_pk", blob["recovery_signing_pk"])
            self._db.set_meta("org_recovery_wrapped_kek", new.wrapped_kek)
            self._db.set_meta("org_recovery_stale", "0")
            self._db.set_meta("org_recovery_threshold", str(blob["threshold"]))
            self._db.set_meta("org_recovery_shares", str(blob["total_shares"]))
        self._audit_log("org_recovery_setup", json.dumps(
            {"threshold": blob["threshold"], "shares": blob["total_shares"]}).encode())

    @oplock.held
    def setup_org_recovery(
        self, threshold: int = 3, shares: int = 5, *, replace: bool = False,
    ) -> list[tuple[int, bytes]]:
        """Printed shares of a vault without a server; with one they are set up
        there first (org_recovery_server.setup_and_register).

        ``replace``: required when shares exist: the new ones void every share
        handed out before (lockout review N4). Returns (index, share) pairs.
        """
        self._require_unlocked()
        if pending_states.has_server(self._db):
            raise ValueError("The shares of a vault with a server are set up on the server (setup_and_register)")
        if self.org_recovery_configured() and not replace:
            raise OrgRecoveryExistsError(
                "Org recovery is already set up; a new setup invalidates "
                "every existing share."
            )
        new = self.new_org_recovery(threshold, shares)
        self.keep_org_recovery(new)
        return new.shares

    def org_recovery(self, shares: list[tuple[int, bytes]], new_password: str) -> None:
        """Set a new password with enough printed shares, on a locked vault
        (org_recovery_server.reset_with_shares): on the server first, if any."""
        from .org_recovery_server import reset_with_shares

        reset_with_shares(self, shares, new_password)

    def note_org_recovery(self) -> None:
        self._audit_log("org_recovery", b'{"action": "password_reset_via_recovery"}')

    def set_password_after_shares(self, new_password: str) -> None:
        """The local half for a vault without a server (open_with_shares opened it)."""
        self._set_local_password(new_password, take_snapshot(self._db, "org-recovery"))

    def open_with_shares(self, shares: list[tuple[int, bytes]]) -> bytearray:
        """Open the locked vault with printed shares; returns the recovery
        secret they carry (the caller wipes it). Nothing is written but what an
        unlock writes. ValueError: they are not this vault's shares."""
        from nacl.public import PublicKey, SealedBox

        from ..crypto.aead import decrypt_keypair_wrap
        from ..crypto.shamir import reconstruct_secret

        if not self._db.exists():
            raise FileNotFoundError("Vault not found.")
        self._db.open()
        recovery_pk_hex = self._db.get_meta("org_recovery_pk")
        wrapped_kek_hex = self._db.get_meta("org_recovery_wrapped_kek")
        if not recovery_pk_hex and not wrapped_kek_hex:
            raise ValueError("Organizational recovery not configured. Run setup first.")
        if not recovery_pk_hex or not wrapped_kek_hex:
            raise ValueError(
                "Legacy organizational recovery must be reconfigured before use."
            )
        try:
            recovery_pk = PublicKey(bytes.fromhex(recovery_pk_hex))
        except (ValueError, TypeError) as exc:
            raise ValueError("Invalid organizational recovery public key.") from exc
        try:
            secret = bytearray(reconstruct_secret(shares))
        except Exception as e:
            raise ValueError(f"Failed to reconstruct recovery key: {e}") from e

        kek = bytearray()
        try:
            # R16-L4: a version 2 setup here, or a version 1 one (the secret
            # itself); a web setup adopted by adopt_logged_org_recovery is sealed
            # to its Ed25519 key's X25519 form (the log names only that key).
            candidates = [org_recovery_box_key(secret, version) for version in ORG_RECOVERY_VERSIONS]
            candidates += [
                org_recovery_signing_key(secret, version).to_curve25519_private_key()
                for version in ORG_RECOVERY_VERSIONS
            ]
            # Also rejects a valid-but-wrong share set.
            private = next((key for key in candidates if bytes(key.public_key) == bytes(recovery_pk)), None)
            if private is None:
                raise ValueError("Recovery shares do not match this vault.")
            kek[:] = SealedBox(private).decrypt(bytes.fromhex(wrapped_kek_hex))
        except Exception as exc:
            secret[:] = bytes(len(secret))
            raise ValueError(
                "Recovery key reconstruction failed — shares may be incorrect."
            ) from exc

        user_id = self._db.get_meta("user_id")
        kp_data = bytearray()
        try:
            try:
                kp_data[:] = decrypt_keypair_wrap(
                    envelope_blob=bytes.fromhex(self._db.get_meta("encrypted_keypair")),
                    kek=kek, user_object_id=ulid_to_bytes(user_id),
                )
            except Exception as exc:
                raise ValueError("Failed to decrypt keypair with recovered KEK.") from exc
            self._keypair = KeyPair.from_private_bytes(
                kp_data, bytes.fromhex(self._db.get_meta("signing_pk")),
                bytes.fromhex(self._db.get_meta("encryption_pk")))
            self._under_sync_lock("the account anchor", self._record_account_anchor)
            self._user_id = user_id
            self._dek_mgr = DEKManager(self._db, kek, lambda: (self._user_id, self._keypair))
            self._dek_mgr.classify_legacy_foreign_deks()
            self._dek_mgr.unlock_all_deks()
            self._audit = AuditLog(self._db)
            self._unlocked = True
            self._rebuild_search_index()
        except BaseException:
            secret[:], kek[:] = bytes(len(secret)), bytes(len(kek))
            self.lock()
            raise
        finally:
            kp_data[:] = bytes(len(kp_data))
        return secret

    # ── Granting a member access to a folder (spec 2.4, tech docs 5.1) ──

    @oplock.held
    def grant_folder_access(
        self,
        node_id: str,
        user_id: str,
        recipient_encryption_pk: bytes,
        access_level: str = "read",
        *,
        relevel: bool = False,
    ) -> str:
        """Give ``user_id`` the folder's DEK in a crypto_box access envelope.

        Only a folder's own shared DEK can be granted: a personal, tier-2 or
        audit DEK stays private, and a subfolder without a DEK of its own
        would hand out its parent's. ``recipient_encryption_pk`` must be the
        member's verified (TOFU-pinned) X25519 key. The envelope goes with the
        next push. Returns the envelope id (the existing one if the member
        already holds this access level).

        ``relevel``: the team log changes the member's level here; the held
        envelope is replaced by one at the new level in the same atomic push
        (R16-N5: envelope and log level must agree, teamlog.envelope_valid).
        """
        self._require_unlocked()
        assert self._keypair is not None
        # Review c78fd19 R13-10: checked only by the audit record after the
        # envelope, a process another one had re-keyed or rebound reported the
        # grant as failed while its envelope stayed queued for the next push.
        self.dek_mgr.require_current_kek()
        self._require_current_identity()
        if access_level not in ("read", "write"):
            raise ValueError("access_level must be 'read' or 'write'")
        if not user_id or user_id == self._user_id:
            raise ValueError("Access can only be granted to another member")
        if len(recipient_encryption_pk) != 32:
            raise ValueError("The member's encryption key must be 32 bytes")
        if user_id in queued_for_removal(self._db):
            # docs/SYNC_SINGLE_SOURCE.md 3.5: decided on the state after the
            # outbox lands, where this member is already removed.
            raise ValueError("This member is queued for removal and gets no new key")

        row = self._db.fetchone(
            "SELECT d.id, d.scope FROM nodes n JOIN deks d ON d.id = n.dek_id "
            "WHERE n.id = ? AND n.is_deleted = 0 AND d.node_id = n.id",
            (node_id,),
        )
        if row is None:
            raise ValueError("This folder has no key of its own to share")
        if row["scope"] not in ("folder", "root"):
            raise ValueError(f"A {row['scope']} folder key is never shared")
        dek_id = row["id"]
        self._refuse_team_grant_over_tier2(node_id)

        from ..crypto.envelope_crypto import create_envelope, open_envelope

        from nacl.exceptions import CryptoError

        def sealed_for_member(env) -> bool:
            # crypto_box is symmetric: our key and the member's current key
            # open it only if it is sealed for that key (review 688edcb: after
            # the member's rotation the old envelope is for a key they no
            # longer have, and returning it never gave the folder back).
            try:
                opened = open_envelope(
                    bytes(env["encrypted_dek"]),
                    self._keypair.to_nacl_private_key().encode(),
                    bytes(recipient_encryption_pk),
                )
            except CryptoError:
                return False
            opened[:] = b"\x00" * len(opened)
            return True

        # After a member's new keys one sealed to the old ones may stand next to
        # the live one; the live one is the held one.
        held = [
            (env, sealed_for_member(env)) for env in self._db.fetchall(
                "SELECT id, access_level, encrypted_dek FROM access_envelopes "
                "WHERE dek_id = ? AND user_id = ?",
                (dek_id, user_id),
            )
        ]
        held.sort(key=lambda pair: (not pair[1], pair[0]["access_level"] != access_level))
        existing, current = held[0] if held else (None, False)
        stale = None
        if existing is not None:
            if current and existing["access_level"] == access_level:
                dead = [env for env, live in held if not live]
                if dead and not pending_states.rekey_batch(self._db) and not pending_states.blocker(
                    self._db, pending_states.GRANT_AGAIN
                ):
                    # The dead ones go in one atomic push with the live one,
                    # as for a re-grant over a dead envelope (review 688edcb).
                    self._withdraw_dead_envelopes(existing["id"], dek_id, user_id, dead)
                    outbox.queue_write(self._db, node_id)
                return existing["id"]
            if current and not relevel:
                raise ValueError(
                    f"The member already has {existing['access_level']} access to this folder"
                )
            pending_states.refuse_if_blocked(self._db, pending_states.GRANT_AGAIN)
            stale = existing

        encrypted_dek = create_envelope(
            self.dek_mgr.unlock_dek(dek_id),
            self._keypair.to_nacl_private_key().encode(),
            bytes(recipient_encryption_pk),
        )
        envelope_id = new_ulid()
        with self._db.transaction(immediate=True):
            # Again in the write lock: a change elsewhere since the check above.
            self.dek_mgr.require_current_kek()
            self._require_current_identity()
            self._db.execute(
                "INSERT INTO access_envelopes "
                "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (envelope_id, dek_id, user_id, self._user_id, access_level, encrypted_dek),
            )
            if stale is not None:
                # The dead envelopes are withdrawn in the same atomic push.
                self._withdraw_dead_envelopes(envelope_id, dek_id, user_id, [env for env, _ in held])
            # Envelopes are pushed with their folder.
            outbox.queue_write(self._db, node_id)
            self._audit_log(
                "grant",
                json.dumps({
                    "target": node_id, "user": user_id, "access_level": access_level,
                }).encode(),
            )
        return envelope_id

    def _withdraw_dead_envelopes(self, keep_id: str, dek_id: str, user_id: str, dead: list) -> None:
        """Withdraw ``dead`` envelopes of a member in one atomic unit with ``keep_id``.

        R13 i23 (TeamLogMachine, seed 190002): a grant still waiting with its
        log records goes with them, and the server has nothing to withdraw:
        ``keep_id`` stays a grant of its own. In a batch the earlier
        access.set, still queued, decided the level the new envelope was sent
        at, and the server refused every push of this device; dropped as the
        full resync asks, the batch took the new access.set with it."""
        tombstones = []
        with self._db.transaction(immediate=True):
            for env in dead:
                unsent = outbox.is_pending(self._db, outbox.ENVELOPE, env["id"])
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (env["id"],))
                if unsent and outbox.has(self._db, outbox.TEAM_GRANT, env["id"]):
                    outbox.sent(self._db, outbox.TEAM_GRANT, env["id"])
                    continue
                tombstones.append({
                    "id": env["id"],
                    "dek_id": dek_id,
                    "user_id": user_id,
                    "access_level": env["access_level"],
                    "encrypted_dek": bytes(env["encrypted_dek"]).hex(),
                    "unsent": unsent,
                })
            if tombstones:
                pending_states.set_rekey_batch(self._db, {
                    "object_ids": [keep_id] + [t["id"] for t in tombstones],
                    "envelope_tombstones": tombstones,
                })

    def withdraw_unsent_grant(self, envelope_id: str) -> None:
        """Drop a local envelope the server refused (it was never shared)."""
        self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))

    def seal_handover_envelopes(
        self, user_id: str, recipient_encryption_pk: bytes, dek_ids: list[str],
    ) -> list[str]:
        """Envelopes of ``dek_ids`` for the new admin of a handover (review 8bc70f7 M1).

        No grant: the log gives the admin the keys by the role, so there is
        no access.set, folder write or audit record; they go only in the
        request of the member.role records (SyncClient.send_handover). A key
        without a row here, one this vault cannot open, or one the member
        already has an envelope of, is left out. Returns the envelope ids.
        """
        from nacl.exceptions import CryptoError

        from ..crypto.envelope_crypto import create_envelope

        self._require_unlocked()
        assert self._keypair is not None
        self.dek_mgr.require_current_kek()
        self._require_current_identity()
        if len(recipient_encryption_pk) != 32:
            raise ValueError("The member's encryption key must be 32 bytes")
        sealed = []
        for dek_id in dek_ids:
            # No row: the server lost the folder with its database and the log
            # names it still (N1 of R13 lost grant D); no row takes its envelope.
            if not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)) or self._db.fetchone(
                "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (dek_id, user_id)
            ):
                continue
            try:
                dek = self.dek_mgr.unlock_dek(dek_id)
            except (KeyError, CryptoError, ValueError):
                continue
            sealed.append((new_ulid(), dek_id, create_envelope(
                dek, self._keypair.to_nacl_private_key().encode(), bytes(recipient_encryption_pk),
            )))
        with self._db.transaction(immediate=True):
            self.dek_mgr.require_current_kek()
            self._require_current_identity()
            for envelope_id, dek_id, encrypted_dek in sealed:
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, 'write', ?)",
                    (envelope_id, dek_id, user_id, self._user_id, encrypted_dek),
                )
        return [envelope_id for envelope_id, _, _ in sealed]

    def holds_unopenable_key(self, dek_id: str) -> bool:
        """A row of ``dek_id`` this vault holds but does not open (R13 d15-sa
        review 5 B1): a re-key from it can never be made here. No row is
        not this: the key may still come with a pull."""
        return bool(self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,))) and not self.opens_key(dek_id)

    def opens_key(self, dek_id: str) -> bool:
        """Whether this vault opens ``dek_id`` now (a row of it is not enough:
        R13 d15-sa review 5 B1, a new admin held the former admin's row of a
        folder's current key, which only that account's KEK opens)."""
        from nacl.exceptions import CryptoError

        self._require_unlocked()
        try:
            self.dek_mgr.unlock_dek(dek_id)  # cached by the key manager
        except (KeyError, CryptoError, ValueError):
            return False
        return True

    def settle_handover_envelopes(self, envelope_ids: list[str], landed: bool) -> None:
        """After a handover request failed: its envelopes are the server's if
        the unit landed (a lost reply), else they never existed."""
        with self._db.transaction():
            for envelope_id in envelope_ids:
                if not landed:
                    self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
                outbox.sent(self._db, outbox.ENVELOPE, envelope_id)

    # ── Re-key after user revocation (spec 9.3) ──

    def _refuse_rekey_over_conflicts(self, dek_ids: list[str]) -> None:
        """Review e4cd15a #3: a re-key re-seals every row of the folder one
        version up and pushes it. A row with an open sync conflict (e.g. the
        edit a rebased re-key held, M1) would go out as a plain local edit over
        the other device's change, and the conflict would vanish. The user
        settles it first; the queued re-key then runs with the next push."""
        marks = ",".join("?" * len(dek_ids))
        rows = self._db.fetchall(
            "SELECT c.object_id FROM sync_conflicts c WHERE "
            f"c.object_id IN (SELECT id FROM nodes WHERE dek_id IN ({marks})) "
            "OR c.object_id IN (SELECT id FROM nodes WHERE parent_id IN "
            f"(SELECT id FROM nodes WHERE dek_id IN ({marks}))) "
            "OR c.object_id IN (SELECT id FROM entries WHERE node_id IN "
            f"(SELECT id FROM nodes WHERE dek_id IN ({marks}))) "
            "ORDER BY c.object_id",
            tuple(dek_ids) * 3,
        )
        if rows:
            raise RekeyBlockedByConflicts([r["object_id"] for r in rows])

    @oplock.held
    def rekey_after_handover(self, former_admin_id: str) -> int:
        """New admin: re-key the team folders a former admin held only as admin.

        Review c78fd19 (R13-8): after ``member.role`` admin -> member the
        former admin kept every folder key they made and the log took their
        copies under it (``former_admins``) until a re-key nobody made. Every
        folder that names them there and whose current key this vault opens
        gets a new key, sealed to the log's recipients (the former admin only
        with an ``access.set`` of their own). A folder they may write anyway is
        left alone unless its current key is theirs: the admins hold such a
        key only through their envelope, which a removal ends
        (R16-N10, teamlog.envelope_valid) and a reseed cannot
        put back (R19). Returns the folders re-keyed (the batch is pending).
        """
        return self.rekey_after_revocation(former_admin_id, handover=True)

    def _handover_rekey_rows(self, team, former_admin_id: str) -> list[dict]:
        from nacl.exceptions import CryptoError

        rows = []
        member = team.members.get(former_admin_id)
        refused = self._db.get_meta_json(REFUSED_COPIES_META) or {}
        for folder in sorted(team.folders):
            # Review e443cbc R15 (TeamLogMachine, goal #429): write lowered to
            # read leaves the member's key stale in the log, which then refuses
            # every new write there until a re-key nobody made.
            downgraded = (
                member is not None and member.active and former_admin_id in team.stale.get(folder, ())
            )
            if not downgraded and former_admin_id not in team.former_admins.get(folder, ()):
                continue
            # R16-N10 (before a removal) and manual stateful-deep 46855934415
            # (R19, any handover): a current key the former admin made
            # is re-keyed even where they may write. Their envelope was the
            # only way the admins held it; after a reseed the emptied server
            # had neither that envelope nor the key until their own rejoin,
            # which could send neither (a member sends no folder key and may
            # not write the folder itself), so the folder and every admin
            # item below it never came back.
            made_by_them = team.folders[folder][-1][1] == former_admin_id
            if not downgraded and teamlog.may_write(team, folder, former_admin_id) and not made_by_them:
                continue
            dek_id = teamlog.current_key(team, folder)
            if not self._db.fetchone(
                "SELECT 1 FROM nodes WHERE id = ? AND dek_id = ?", (folder, dek_id)
            ):
                # Review 10 follow-up (folder_back_on_the_key_of_a_withdrawn_grant):
                # tombstone GC took the folder, and the handover had sealed its
                # key to the new admin. Back as a member, they kept that live
                # envelope for good: no folder here to re-key. With no folder
                # _rekey_rows withdraws it; once the folder is back on the key
                # the next push re-keys it (former_admins still names them).
                if not (self._db.fetchone("SELECT 1 FROM deks WHERE id = ? AND node_id IS NULL", (dek_id,))
                        and not self._db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (folder,))
                        and self._db.fetchone(
                            "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                            (dek_id, former_admin_id))):
                    continue  # not pulled here yet: the next push re-keys it
                rows.append({"dek_id": dek_id, "sealed_here": 1})
                continue
            try:
                self._dek_mgr.unlock_dek(dek_id)
            except (KeyError, CryptoError, ValueError):
                continue  # the handover grant has not reached this device
            if folder in refused and not self._opens_own_meta(folder):
                # Manual stateful-deep on b9fabba (SecondAdminMachine@74): the
                # server lost the re-keys that sealed this folder's name again
                # and holds only a later move by the former admin, which the
                # log here refuses. This copy is sealed with a key no envelope
                # or archive here opens: the re-key put it over the refused copy
                # (onto_refused_copy) with 'DEK not found' on every sync. It
                # waits, as above, until a copy this device opens arrives.
                continue
            rows.append({"dek_id": dek_id, "sealed_here": 1})
        # R16-N19 (capability review run 638): a share a server without its log
        # took alone and the log then would not take; the member may hold the
        # key. Its folder is re-keyed unless that key is an older one, or the
        # log gives them the folder by now.
        listed = {row["dek_id"] for row in rows}
        for dek_id in sorted(pending_states.leaked_grant_keys(self._db, former_admin_id)):
            folder, gen = team.dek_index.get(dek_id, (None, None))
            if dek_id in listed or teamlog.is_admin(team, former_admin_id) or folder is not None and (
                    gen != len(team.folders[folder]) - 1 or team.access.get(folder, {}).get(former_admin_id)):
                continue
            rows.append({"dek_id": dek_id, "sealed_here": 1})
        return rows

    def _opens_own_meta(self, node_id: str) -> bool:
        from nacl.exceptions import CryptoError

        row = self._db.fetchone("SELECT encrypted_meta FROM nodes WHERE id = ?", (node_id,))
        try:
            self._dek_mgr.unlock_dek(bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id))
        except (KeyError, CryptoError, ValueError):
            return False
        return True

    @oplock.held  # review 8bc70f7 #3: lost in 3975939 (tests/test_review14_oplock_coverage.py)
    def rekey_after_revocation(
        self, revoked_user_id: str, handover: bool = False, lost: Optional[dict] = None,
    ) -> int:
        """Re-key all folders where a revoked user had access.

        After revoking a user's access, this method:
        1. Finds all folders where the user had access_envelopes.
        2. Generates new DEKs for those folders (via dek_mgr.rekey_folder).
        3. Re-encrypts all entries in those folders with the new DEKs.
        4. Removes the revoked user's access_envelopes.
        5. Creates new access_envelopes for remaining users.

        Args:
            revoked_user_id: The user_id of the revoked user.
            handover: Nobody is removed: the folders ``revoked_user_id`` held
                as admin (rekey_after_handover).
            lost: Of a handover, only the folders whose current key, made by
                them, the server lost and this vault never held, from the
                earlier key held here (lost_log_key.lost_log_keys). The
                folder.key record names the lost one as replaced (log_prev).

        Returns:
            Number of folders re-keyed.
        """
        self._require_unlocked()
        assert self._dek_mgr is not None
        assert self._keypair is not None
        assert self._user_id is not None

        pending_states.refuse_if_blocked(self._db, pending_states.REKEY)

        if handover:
            team = local_team_state(self._db)
            if lost:
                rows = [{"dek_id": old, "sealed_here": 1, "log_prev": key} for key, old in sorted(lost.items())]
            else:
                rows = self._handover_rekey_rows(team, revoked_user_id) if team is not None else []
            # The former admin stays a member: only the members queued for
            # removal are withheld, and the archive names nobody as removed.
            withheld = queued_for_removal(self._db)
            return self._rekey_rows(rows, revoked_user_id, team, withheld, handover=True)

        # Find all DEKs where the revoked user has access_envelopes
        rows = self._db.fetchall(
            "SELECT dek_id, MAX(created_by = ?) AS sealed_here FROM access_envelopes "
            "WHERE user_id = ? GROUP BY dek_id",
            (self._user_id, revoked_user_id),
        )
        # Review 7c10379 (state machine: the second admin gets stuck): a key
        # this account cannot open, shared by another admin, is that admin's to
        # re-key (queue_revoked_holders on their devices). Opened here, every
        # push of this desktop raised CryptoError and the member stayed queued.
        # A key sealed here, or an own key whose copy is stale (a server kept
        # it from before a password change), stays in: it must not pass as
        # re-keyed.
        foreign = set(self._db.get_meta_json("foreign_dek_ids") or [])
        rows = [r for r in rows if r["sealed_here"] or r["dek_id"] not in foreign]
        # Stateful test SM24a: a key the member knew through a grant of this
        # account withdrawn without a re-key, that a folder here still uses.
        listed = {r["dek_id"] for r in rows}
        rows += [
            {"dek_id": dek_id, "sealed_here": 1}
            for dek_id in sorted(pending_states.withdrawn_holder_keys(self._db, revoked_user_id))
            if dek_id not in listed
        ]
        withheld = queued_for_removal(self._db) | {revoked_user_id}
        team = local_team_state(self._db)
        if team is not None:
            # Folders the team log lists the member in (access, or a key they
            # still know) are re-keyed even where this device holds no
            # envelope of theirs (granted from another device).
            listed = {r["dek_id"] for r in rows}
            for folder in sorted(team.folders):
                if (
                    revoked_user_id in team.access.get(folder, {})
                    or revoked_user_id in team.stale.get(folder, set())
                ):
                    dek_id = teamlog.current_key(team, folder)
                    if dek_id in listed or not self._db.fetchone(
                        "SELECT 1 FROM deks WHERE id = ?", (dek_id,)
                    ):
                        continue
                    rows.append({"dek_id": dek_id, "sealed_here": 1})
                    listed.add(dek_id)
        # R13 d15-sa review 5 B1, SPEC G4: a row this vault holds but cannot
        # open (another account's, its only envelope withdrawn; or an own key
        # that opens nowhere here): every push raised CryptoError and nothing
        # of this device went out. The member's envelope stays, so the folder
        # is asked for again (queue_revoked_holders) and waits for a device
        # that opens the key (rekeys_this_device_cannot_make names it).
        makes = [r for r in rows if self.opens_key(r["dek_id"]) or not self._db.fetchone(
            "SELECT 1 FROM nodes WHERE dek_id = ?", (r["dek_id"],))]
        return self._rekey_rows(makes, revoked_user_id, team, withheld)

    def _rekey_rows(
        self, rows: list, revoked_user_id: str, team, withheld: set, handover: bool = False,
    ) -> int:
        if not rows:
            return 0
        self._refuse_rekey_over_conflicts([r["dek_id"] for r in rows])
        if team is not None:
            refuse_if_removed_is_back(self, team, [r["dek_id"] for r in rows], withheld)

        rekey_count = 0
        new_dek_ids: list[str] = []
        dek_map: dict[str, str] = {}
        log_prev: dict[str, str] = {}
        archive_ids: list[str] = []
        changed_node_ids: list[str] = []
        changed_entry_ids: list[str] = []
        new_envelope_ids: list[str] = []
        envelope_tombstones: list[dict] = []

        take_snapshot(self._db, "rekey")
        # Unpushed edits made before the re-key: their content is not the
        # server's, so a rebase must not replace it (review 688edcb V1).
        edited_before = outbox.queued_ids(self._db, "nodes") | outbox.queued_ids(
            self._db, "entries"
        )
        self._db.begin()
        try:
            for row in rows:
                old_dek_id = row["dek_id"]

                # Every node sharing this DEK (owner folder plus subfolders
                # created without their own DEK) must move to the new DEK.
                affected_rows = self._db.fetchall(
                    "SELECT id, parent_id, encrypted_meta FROM nodes WHERE dek_id = ?", (old_dek_id,)
                )
                if not affected_rows:
                    # DEK not associated with a node (tier2, audit, or a folder
                    # key re-keyed away). Stateful test SM32: two devices granted
                    # the folder; the other one's re-key withdrew only its own
                    # envelope and the member's envelope here stayed live. With
                    # no folder to re-key, the member's envelope still goes.
                    # R16-N13 (gate 32 deep run on f842e63): tombstone GC took the
                    # folder here and another device of the account (a full
                    # resync) sent it back on this key; nobody knew the member
                    # held it. Noted, it is re-keyed once it is back here
                    # (queue_revoked_holders; withdrawn_holder_keys wants it live).
                    if not handover:
                        pending_states.note_withdrawn_holder(self._db, old_dek_id, revoked_user_id)
                    for env in self._db.fetchall(
                        "SELECT id, dek_id, user_id, created_by, access_level, encrypted_dek "
                        "FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                        (old_dek_id, revoked_user_id),
                    ):
                        envelope_tombstones.append({
                            "id": env["id"],
                            "dek_id": env["dek_id"],
                            "user_id": env["user_id"],
                            "created_by": env["created_by"],
                            "access_level": env["access_level"],
                            "encrypted_dek": bytes(env["encrypted_dek"]).hex(),
                            "unsent": outbox.is_pending(self._db, outbox.ENVELOPE, env["id"]),
                        })
                        self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (env["id"],))
                    continue
                affected_ids = [r["id"] for r in affected_rows]
                owner_row = self._db.fetchone(
                    "SELECT node_id FROM deks WHERE id = ?", (old_dek_id,)
                )
                node_id = (
                    owner_row["node_id"]
                    if owner_row is not None and owner_row["node_id"] in affected_ids
                    else affected_ids[0]
                )
                id_marks = ",".join("?" * len(affected_ids))

                # Get the old DEK (still cached)
                old_dek = self._dek_mgr.unlock_dek(old_dek_id)

                # Generate new DEK for this folder
                new_dek_id, new_dek = self._dek_mgr.rekey_folder(
                    old_dek_id, node_id, removed_user_id=None if handover else revoked_user_id
                )
                new_dek_ids.append(new_dek_id)
                dek_map[old_dek_id] = new_dek_id
                if dict(row).get("log_prev"):
                    log_prev[old_dek_id] = row["log_prev"]
                archive_row = self._db.fetchone(
                    "SELECT id FROM dek_archive WHERE replaced_by = ?", (new_dek_id,)
                )
                if archive_row is None:
                    raise RuntimeError(f"Missing DEK archive for re-keyed node {node_id}")
                archive_ids.append(archive_row["id"])
                # Not a folder whose name another folder's key seals (left behind
                # by a move of the folder above): the server refuses it here, and
                # with it the whole re-key (r2-launder review 2). It waits for the
                # user's move like the items beside it.
                # Nor one under a key of this folder not held here: it cannot be
                # sealed again, and a push does not take it as it is.
                own_names = [r["id"] for r in affected_rows if (sealed_with := header_key(r["encrypted_meta"]))
                             == old_dek_id or not (self._sealed_elsewhere(sealed_with, r["parent_id"])
                                                   or self._waits_for_its_key(sealed_with, old_dek_id, team))]
                changed_node_ids.extend(own_names)

                outbox.queue_writes(self._db, "nodes", f"id IN ({','.join('?' * len(own_names))})", tuple(own_names))
                self._db.execute(
                    "UPDATE nodes SET dek_id = ? WHERE dek_id = ?",
                    (new_dek_id, old_dek_id),
                )

                # Re-encrypt all entries in these folders that used the old DEK.
                # R15 #441 (stateful run): not those of a deleted folder. The
                # server takes nothing live below one, so the batch was refused
                # on every push; and the push revived the folder for them, which
                # a new admin, who cannot open the parent's key it is sealed
                # with, could not (CryptoError on every push). They keep the
                # old key, as the rest of the trash does.
                # Stateful run p518 (second_admin, c-team): unless this account
                # held the old key only by an envelope (another admin made it):
                # the envelope is withdrawn below, so the trash of a live folder
                # goes under the new key too, or no other device of the account
                # reads or restores it again.
                # #518 (saved program p518-m6-rejoin): a deleted folder's
                # trash too. Its entries stay deleted (nothing live goes below
                # it); kept on the other admin's key, they were lost to this
                # account's other devices once a reseed dropped that key (its
                # maker no longer writes there, so its rejoin does not send it).
                reseal_trash = self._dek_mgr.opened_by_envelope(old_dek_id)
                entry_rows = self._db.fetchall(
                    "SELECT id, node_id, encrypted_meta, encrypted_data, dek_id, version, is_deleted "
                    f"FROM entries WHERE node_id IN ({id_marks}) AND (is_deleted = 0 OR ?) "
                    "AND (node_id IN (SELECT id FROM nodes WHERE is_deleted = 0) "
                    "OR (? AND is_deleted = 1))",
                    (*affected_ids, int(reseal_trash), int(reseal_trash)),
                )

                for entry_row in entry_rows:
                    entry_dek_id = entry_row["dek_id"]
                    # Only re-encrypt entries that inherit from the folder DEK (dek_id IS NULL)
                    # or explicitly use the old DEK
                    if entry_dek_id is not None and entry_dek_id != old_dek_id:
                        continue  # This entry uses a different DEK (e.g., tier2)
                    if entry_row["is_deleted"] and parse_envelope(
                            bytes(entry_row["encrypted_meta"])).dek_id != ulid_to_bytes(old_dek_id):
                        continue  # trash under an earlier key stays as it is

                    entry_id = entry_row["id"]
                    version = entry_row["version"]
                    new_version = queued_base.number_above_all(self._db, entry_id)

                    # Decrypt with old DEK
                    deleted = bool(entry_row["is_deleted"])
                    why = stays_because((
                        (entry_row["encrypted_meta"], BlobKind.ENTRY_META),
                        (entry_row["encrypted_data"], BlobKind.ENTRY_DATA),
                    ), entry_id, version, new_version, old_dek, deleted=deleted)
                    if why is not None:
                        self._leave_on_its_key(entry_row, old_dek_id, why, team)
                        continue
                    meta = open_sealed(
                        entry_row["encrypted_meta"], old_dek, entry_id, version,
                        BlobKind.ENTRY_META, deleted=deleted,
                    )[0]
                    data = open_sealed(
                        entry_row["encrypted_data"], old_dek, entry_id, version,
                        BlobKind.ENTRY_DATA, deleted=deleted,
                    )[0]

                    # Re-encrypt with new DEK: the bytes opened, as they are
                    # (N4 review 2 B1). Read into EntryMeta/EntryData and
                    # written out again, every field gained sort_order 0,
                    # missing timestamps became now and keys the model does
                    # not know (the phone's notes) were dropped: a web user's
                    # queued edit met a content change and stayed a conflict.
                    encrypted_meta = encrypt(
                        plaintext=meta,
                        dek=new_dek,
                        dek_id=ulid_to_bytes(new_dek_id),
                        object_id=ulid_to_bytes(entry_id),
                        version=new_version,
                        blob_kind=BlobKind.ENTRY_META,
                    )
                    encrypted_data = encrypt(
                        plaintext=data,
                        dek=new_dek,
                        dek_id=ulid_to_bytes(new_dek_id),
                        object_id=ulid_to_bytes(entry_id),
                        version=new_version,
                        blob_kind=BlobKind.ENTRY_DATA,
                    )

                    outbox.queue_write(self._db, entry_id)
                    self._db.execute(
                        "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, "
                        "dek_id = NULL, version = ? WHERE id = ?",
                        (encrypted_meta, encrypted_data, new_version, entry_id),
                    )
                    changed_entry_ids.append(entry_id)

                # Node meta is encrypted with the parent's DEK (personal
                # folders: their own). Re-encrypt every meta blob whose
                # envelope still names the old DEK, otherwise subfolders
                # become undecryptable once the folder points to the new DEK.
                # Stateful test (SecondAdminMachine, p515 m6): as the entries
                # above, not a subfolder of a deleted folder. A new admin's
                # re-key re-sealed it live below the tombstone; the push then
                # revived the deleted folder, whose name is sealed with the
                # former admin's root key (CryptoError on every sync).
                # Manual stateful-deep 46855934415 (R19): and, as the entries
                # above, a deleted folder's name where this account held the
                # old key only by an envelope. Left on it, a reseed (which
                # does not send another account's key) and a full resync lost
                # it: 'DEK not found' for the trash on the other devices.
                # Re-sealed, it stays deleted.
                old_dek_raw_id = ulid_to_bytes(old_dek_id)
                meta_rows = self._db.fetchall(
                    "SELECT id, encrypted_meta, version, is_deleted FROM nodes "
                    f"WHERE (id IN ({id_marks}) OR parent_id IN ({id_marks})) "
                    "AND ((is_deleted = 0 AND (parent_id IS NULL OR parent_id NOT IN "
                    "(SELECT id FROM nodes WHERE is_deleted = 1))) OR (? AND is_deleted = 1))",
                    (*affected_ids, *affected_ids, int(reseal_trash)),
                )
                for meta_row in meta_rows:
                    blob = bytes(meta_row["encrypted_meta"])
                    if parse_envelope(blob).dek_id != old_dek_raw_id:
                        continue
                    meta_node_id = meta_row["id"]
                    meta_version = meta_row["version"]
                    new_version = queued_base.number_above_all(self._db, meta_node_id)
                    why = stays_because(
                        ((blob, BlobKind.NODE_META),), meta_node_id, meta_version, new_version, old_dek,
                        deleted=bool(meta_row["is_deleted"]),
                    )
                    if why is not None:
                        logger.warning("Folder %s stays on key %s: %s", meta_node_id, old_dek_id, why)
                        continue
                    node_meta = open_sealed(
                        blob, old_dek, meta_node_id, meta_version, BlobKind.NODE_META,
                        deleted=bool(meta_row["is_deleted"]),
                    )[0]
                    outbox.queue_write(self._db, meta_node_id)
                    self._db.execute(
                        "UPDATE nodes SET encrypted_meta = ?, version = ? "
                        "WHERE id = ?",
                        (
                            encrypt(
                                plaintext=node_meta,
                                dek=new_dek,
                                dek_id=ulid_to_bytes(new_dek_id),
                                object_id=ulid_to_bytes(meta_node_id),
                                version=new_version,
                                blob_kind=BlobKind.NODE_META,
                            ),
                            new_version,
                            meta_node_id,
                        ),
                    )
                    changed_node_ids.append(meta_node_id)

                old_envelopes = self._db.fetchall(
                    "SELECT id, dek_id, user_id, created_by, access_level, encrypted_dek "
                    "FROM access_envelopes WHERE dek_id = ?",
                    (old_dek_id,),
                )
                for env in old_envelopes:
                    envelope_tombstones.append({
                        "id": env["id"],
                        "dek_id": env["dek_id"],
                        "user_id": env["user_id"],
                        "created_by": env["created_by"],
                        "access_level": env["access_level"],
                        "encrypted_dek": bytes(env["encrypted_dek"]).hex(),
                        "unsent": outbox.is_pending(self._db, outbox.ENVELOPE, env["id"]),
                    })

                self._db.execute(
                    "DELETE FROM access_envelopes WHERE dek_id = ?", (old_dek_id,)
                )

                if team is not None and teamlog.is_team_folder(team, node_id):
                    # docs/DESIGN_TEAM_LOG.md §4.3.1: exactly the log's
                    # recipients, with the log's level and key.
                    if not log_trusted(self._db, self._user_id, self._keypair, team):
                        raise RuntimeError(
                            "The team log's founder is not confirmed on this device; "
                            "no folder key is sealed until it is."
                        )
                    # R16-Z deep run (also on 18c300f): this account too, when
                    # the log gives it access of its own (a member who took the
                    # admin role); skipped, it lost the folder on handing back.
                    for uid, encryption_pk, level in teamlog.key_recipients(team, node_id):
                        if uid in withheld:
                            continue
                        from nacl.public import Box, PublicKey as NaClPublicKey

                        box = Box(self._keypair.to_nacl_private_key(),
                                  NaClPublicKey(bytes.fromhex(encryption_pk)))
                        new_env_id = new_ulid()
                        self._db.execute(
                            "INSERT INTO access_envelopes "
                            "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (new_env_id, new_dek_id, uid, self._user_id, level,
                             bytes(box.encrypt(bytes(new_dek)))),
                        )
                        new_envelope_ids.append(new_env_id)
                    old_envelopes = []
                elif team is not None:
                    # Review 1141a20 H6 (§9): with a log, who holds a key it
                    # does not know never gets the next one.
                    old_envelopes = [e for e in old_envelopes if e["user_id"] == self._user_id]

                for env in old_envelopes:
                    env_user_id = env["user_id"]
                    if env_user_id in withheld:
                        continue  # review a159e97: a queued member is revoked too
                    key_row = reseal_key_row(
                        self._db, env_user_id, env["created_by"], self._user_id
                    )
                    if key_row is None:
                        if env["created_by"] != self._user_id:
                            continue  # review 7c10379 H2: not a grant this account trusts
                        raise RuntimeError(
                            f"Missing verified encryption key for user {env_user_id}"
                        )

                    if not teamlog.takes_a_key(bytes(key_row["encryption_pk"]).hex()):
                        logger.warning("The public key of %s cannot be used: no new folder key for them", env_user_id)
                        continue

                    from nacl.public import Box, PublicKey as NaClPublicKey

                    recipient_pk = NaClPublicKey(bytes(key_row["encryption_pk"]))
                    sender_sk = self._keypair.to_nacl_private_key()
                    box = Box(sender_sk, recipient_pk)
                    encrypted_new_dek = box.encrypt(bytes(new_dek))

                    new_env_id = new_ulid()
                    self._db.execute(
                        "INSERT INTO access_envelopes "
                        "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            new_env_id,
                            new_dek_id,
                            env_user_id,
                            self._user_id,
                            vouched_access_level(self._db, env["id"], env["access_level"]),
                            encrypted_new_dek,
                        ),
                    )
                    new_envelope_ids.append(new_env_id)

                rekey_count += 1

            audit = self._audit or AuditLog(self._db)
            audit_dek_id, audit_dek = self._dek_mgr.get_audit_dek()
            audit_id = audit.append(
                actor_id=self._user_id,
                action="rekey",
                signing_key=self._keypair.to_nacl_signing_key(),
                detail_plaintext=json.dumps({
                    ("former_admin" if handover else "revoked_user"): revoked_user_id,
                    "folders_rekeyed": rekey_count,
                }).encode(),
                audit_dek=audit_dek,
                audit_dek_id=audit_dek_id,
            )

            object_ids = set(
                new_dek_ids
                + archive_ids
                + changed_node_ids
                + changed_entry_ids
                + new_envelope_ids
                + [item["id"] for item in envelope_tombstones]
                + [audit_id]
            )
            # Review 526419e #1: refused here, not by a 422 on every sync.
            self._require_one_sync_unit(
                object_ids,
                "The re-key after the admin handover" if handover
                else "Removing this member (the folder re-key)",
            )
            rekeyed_versions: dict[str, int] = {}
            for table, ids in (("nodes", changed_node_ids), ("entries", changed_entry_ids)):
                for object_id in set(ids) - edited_before:
                    version_row = self._db.fetchone(
                        f"SELECT version FROM {table} WHERE id = ?", (object_id,)
                    )
                    rekeyed_versions[object_id] = version_row["version"]
            pending_states.set_rekey_batch(self._db, {
                # A handover re-key removes nobody (the former admin stays a
                # member): nothing may take them as queued for removal.
                "revoked_user_id": None if handover else revoked_user_id,
                **({"handover_from": revoked_user_id} if handover else {}),
                "folders_rekeyed": rekey_count,
                # Old → new DEK: lets the sync client carry the batch over
                # edits other devices push before it lands.
                "dek_map": dek_map,
                # A key made from an earlier one over a lost current key
                # (lost_log_key): the key its folder.key record replaces.
                **({"log_prev": log_prev} if log_prev else {}),
                # Versions the re-key alone produced: a row still at its
                # version carries the server's content, anything else a user edit.
                "rekeyed_versions": rekeyed_versions,
                "object_ids": sorted(object_ids),
                "archive_ids": archive_ids,
                "audit_ids": [audit_id],
                "envelope_tombstones": envelope_tombstones,
            })
            self._db.commit()
        except BaseException:
            self._db.rollback()
            for dek_id in new_dek_ids:
                cached = self._dek_mgr._dek_cache.pop(dek_id, None)
                if cached is not None:
                    cached[:] = b"\x00" * len(cached)
            raise

        return rekey_count

    def _waits_for_its_key(self, named: Optional[str], old_dek_id: str, team) -> bool:
        """Whether ``named`` is a key the team log lists for the folder of
        ``old_dek_id`` and this device does not hold. int10-e2: after a restore
        a member put his item back under the key the server lost. A device that
        holds the key seals it again; the folder's re-key does not wait for it."""
        folders = team.dek_index if team is not None else {}
        return (named in folders and folders[named][0] == folders.get(old_dek_id, (None,))[0]
                and not self.opens_key(named))

    def _leave_on_its_key(self, entry, old_dek_id: str, why: str, team) -> None:
        """rekey_net: this entry stays as it is while its folder's key moves on.
        One that names a key this device does not hold, and that was never the
        folder's (_waits_for_its_key), still stops the re-key."""
        try:
            named = bytes_to_ulid(parse_envelope(bytes(entry["encrypted_meta"])).dek_id)
        except ValueError:
            named = None
        if self._waits_for_its_key(named, old_dek_id, team):
            logger.warning("Entry %s stays on key %s, which this device does not hold", entry["id"], named)
            return
        if named is not None and not self.opens_key(named):
            raise RuntimeError(f"Cannot decrypt entry {entry['id']}; re-key rolled back")
        logger.warning("Entry %s stays on key %s: %s", entry["id"], old_dek_id, why)
        if named == old_dek_id:
            self._db.execute("UPDATE entries SET dek_id = ? WHERE id = ?", (old_dek_id, entry["id"]))

    # ── Tree display ──

    def get_tree(self, node_id: Optional[str] = None, prefix: str = "") -> list[str]:
        """Get a text representation of the vault tree."""
        self._require_unlocked()

        if node_id is None:
            node_id = self._db.get_meta("root_node_id")

        lines = []
        children = self.list_nodes(node_id)
        entries = self.list_entries(node_id, closed=True)
        all_items = (
            [(c["name"] + (DOES_NOT_OPEN if self.why_closed(c["id"]) else ""), c["id"], True) for c in children]
            + [(e["name"], e["id"], False) for e in entries]
        )

        for i, (name, item_id, is_folder) in enumerate(all_items):
            is_last = i == len(all_items) - 1
            connector = "└── " if is_last else "├── "
            icon = "[D] " if is_folder else "[E] "
            lines.append(f"{prefix}{connector}{icon}{name}")

            if is_folder:
                extension = "    " if is_last else "│   "
                lines.extend(self.get_tree(item_id, prefix + extension))

        return lines

    # ── Internal helpers ──

    def _open_node(self, row) -> NodeMeta:
        return NodeMeta.from_json(self._opened(row, self._node_meta_dek, BlobKind.NODE_META).text[BlobKind.NODE_META])

    def _sealed_elsewhere(self, key: Optional[str], folder_id: Optional[str]) -> bool:
        """Whether something in ``folder_id`` is sealed with ``key`` for others
        than who reads the folder: the user's move seals it for the folder."""
        try:
            return key is not None and sealed_for_readers_here(
                self._db, confirmed_team(self._db), key, folder_id)
        except OtherReaders:
            return True

    def _key_in_place(self, blob: bytes, dek_id: Optional[str], folder_id: Optional[str]) -> Optional[str]:
        """The key an item or a folder's name, held as ``blob``, is sealed with
        when it is changed or restored where it is, by the confirmed team log
        (misplaced.sealed_for_readers_here); None: the key of ``folder_id``,
        the folder it is in. ``dek_id``: what it is without that log.

        Only the user's move gives new readers. A change that would keeps the
        key ``blob`` is sealed with and waits for a move (review 1 B2), also
        what a key of this account alone seals, an item out of the trash and
        one that leaves tier 2 (review 2 B1). Nor is anything in the root
        sealed for it in place: a pull hangs there what it holds no folder of
        (the log is withheld), and an edit took it from the members."""
        held = header_key(blob)
        if folder_id == self._db.get_meta("root_node_id"):
            return dek_id
        try:
            return None if sealed_for_readers_here(self._db, confirmed_team(self._db), held, folder_id) else dek_id
        except OtherReaders:
            return held

    def waits_for_a_move(self, object_id: str) -> bool:
        """Whether a change of this folder or item waits for the user's move
        (_key_in_place): the message about a push names the way out."""
        row = self._db.fetchone(
            "SELECT encrypted_meta, parent_id AS folder FROM nodes WHERE id = ? AND is_deleted = 0 UNION ALL "
            "SELECT encrypted_meta, node_id FROM entries WHERE id = ? AND is_deleted = 0", (object_id, object_id))
        return row is not None and self._sealed_elsewhere(header_key(row["encrypted_meta"]), row["folder"])

    def _node_meta_dek(self, row) -> tuple[str, bytearray]:
        """DEK that encrypts a folder's meta (row: id, parent_id, dek_id, encrypted_meta).

        The parent's DEK, except a personal root, whose name is under its
        own DEK so that only the owner reads it (desktop and web alike).
        """
        own_dek_id = row["dek_id"]
        if own_dek_id is not None and row["parent_id"] is not None:
            header_dek_id = bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)
            if header_dek_id == own_dek_id:
                return own_dek_id, self.dek_mgr.unlock_dek(own_dek_id)
            if self._sealed_elsewhere(header_dek_id, row["parent_id"]):  # another team folder's (misplaced.py)
                return header_dek_id, self.dek_mgr.unlock_dek(header_dek_id)
            usual, team = self.dek_mgr.get_dek_for_node(row["parent_id"]), confirmed_team(self._db)
            of = {key["id"]: key["node_id"] for key in self._db.fetchall(
                "SELECT id, node_id FROM deks WHERE id IN (?, ?)", (header_dek_id, usual[0]))}
            if team is not None and header_dek_id in of and of[header_dek_id] != of.get(usual[0]) and not replaced_in_log(
                    team, batch_replaced(self._db), header_dek_id):
                # It lies in a folder that waits, on this or another device of mine: sealed as it is there. An older
                # key of the same folder stays shut.
                return header_dek_id, self.dek_mgr.unlock_dek(header_dek_id)
            return usual
        return self.dek_mgr.get_dek_for_node(row["parent_id"] or row["id"])

    def _opens_node(self, node_id: Optional[str]) -> bool:
        """Whether this account holds the key of the folder ``node_id``."""
        return self.why_closed(node_id) is None

    def why_closed(self, node_id: Optional[str]) -> Optional[str]:
        """What to tell a person about a folder that does not open; None: it opens."""
        self._require_unlocked()
        try:
            self.dek_mgr.get_dek_for_node(node_id)
        except KeyDoesNotOpen as exc:
            return str(exc)
        except NOT_OPENED:
            return "This folder does not open: its key has not reached this device ('sezam status' says what waits)."
        return None

    def _shared_top_ids(self, root_id: str, mine: Callable[[], set[str]]) -> list[str]:
        """Review f474fc4 R18-L7: folders of this account below a folder it
        cannot open (shared from another account's tree). Its root lists them,
        as the web does; their name is sealed under that parent's key. Not one
        below a folder that has a line itself: it stands there."""
        return [r["id"] for r in self._db.fetchall(
            "SELECT id, parent_id FROM nodes WHERE is_deleted = 0 AND parent_id IS NOT NULL AND parent_id != ?",
            (root_id,),
        ) if (self._opens_node(r["id"]) or r["id"] in mine()) and not self._has_a_line(r["parent_id"], mine)]

    def _folders_of_mine(self) -> set[str]:
        """Folders of this account's also while their key is not here: the team
        log lets it read them, or it made or changed them or something in them
        and has not sent it. Whoever waited for the new key of a shared folder
        saw it vanish."""
        team, me = confirmed_team(self._db), self._db.get_meta("user_id")
        return {row[0] for row in self._db.fetchall(
            f"SELECT node_id FROM entries t WHERE is_deleted = 0 AND {outbox.queued('t')} "
            f"UNION SELECT id FROM nodes t WHERE is_deleted = 0 AND {outbox.queued('t')}")
        } | {folder for folder in (team.folders if team is not None else ()) if me in teamlog.readers(team, folder)}

    def _has_a_line(self, folder_id: str, mine: Callable[[], set[str]]) -> bool:
        """Whether the folder stands in this account's tree: it opens or is one
        of ``mine`` (_folders_of_mine), or it hangs below one that does, or in
        the root (_shown_closed)."""
        root_id, seen, below = self._db.get_meta("root_node_id"), set(), None
        while folder_id not in seen:
            seen.add(folder_id)
            row = self._db.fetchone("SELECT parent_id, encrypted_meta, is_deleted FROM nodes WHERE id = ?", (folder_id,))
            if row is None:
                return False
            if folder_id == root_id or row["is_deleted"]:  # the root lists what is left in a deleted one
                return folder_id == root_id if below is None else self._shown_closed(below, root_id)
            if self._opens_node(folder_id) or folder_id in mine():
                return True
            if row["parent_id"] is None:
                return self.does_not_open(folder_id)
            folder_id, below = row["parent_id"], row
        return False

    def locked_by(self, dek_id: str) -> Optional[str]:
        """What a key locks, as a person knows it; None when nothing (a folder's earlier key)."""
        for what, found in (
            ("", "SELECT id FROM nodes WHERE dek_id = ? AND is_deleted = 0 ORDER BY id"),
            ("an item in ", "SELECT node_id FROM entries WHERE dek_id = ? AND is_deleted = 0"),
            ("earlier versions in ", "SELECT e.node_id FROM entry_history h JOIN entries e ON e.id = h.entry_id "
                                     "WHERE h.dek_id = ? AND e.is_deleted = 0"),
        ):
            row = self._db.fetchone(found, (dek_id,))
            if row is not None:
                return what + (self._build_node_path(row[0]) or "the top folder")
        return LOG_DETAILS if self._db.fetchone(
            "SELECT 1 FROM audit_log WHERE substr(encrypted_details, 4, 26) = ?", (ulid_to_bytes(dek_id),)) else None

    def closed(self) -> set[str]:
        """What in this vault does not open here (SPEC G4), as a person knows it."""
        return {what for key in self.dek_mgr.unopened() if (what := self.locked_by(key))}

    def _content_is_closed(self) -> bool:
        """Whether a saved copy may be the last that opens a folder, an item or an
        earlier version. The log's own details are no reason to keep one: a log key
        that opens nowhere stays so for good, and every copy would stay with it."""
        return bool(self.closed() - {LOG_DETAILS})

    def does_not_open(self, node_id: Optional[str]) -> bool:
        """A folder of this account's own whose key opens nowhere here (SPEC G4)."""
        row = self._db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node_id,))
        return row is not None and self.dek_mgr.does_not_open(row["dek_id"])

    def _build_node_path(self, node_id: str, mine: Optional[Callable[[], set[str]]] = None) -> str:
        """Build full path for a node (e.g. 'servers/hetzner'). ``mine``: a
        _folders_of_mine that answers once for many paths."""
        parts = []
        current = node_id
        root_id = self._db.get_meta("root_node_id")
        # R16-Z SM22: a parent cycle (an unsent move crossed by a pulled one,
        # until the server refuses it) made unlock walk this path forever.
        seen: set[str] = set()
        mine = mine or cache(self._folders_of_mine)

        while current and current != root_id and current not in seen:
            seen.add(current)
            row = self._db.fetchone(
                "SELECT parent_id, encrypted_meta, dek_id, version, is_deleted FROM nodes WHERE id = ?",
                (current,),
            )
            if row is None or row["is_deleted"]:  # what is left in a deleted folder stands in the root
                break

            parent_id = row["parent_id"]
            # A personal root (top-level, TL7) is named like a folder of the root.
            if parent_id or is_personal_root(self._db, self.dek_mgr, current) or self.does_not_open(current):
                try:
                    parts.append(self._open_node({**dict(row), "id": current}).name)
                except Exception:
                    shared_top = bool(parent_id) and self._has_a_line(current, mine) and not self._has_a_line(
                        parent_id, mine)
                    parts.append(_sealed_folder_name(current, shared_top))  # as list_nodes names it
                    if shared_top:
                        break  # R18-L7

            current = parent_id

        parts.reverse()
        return "/".join(parts)

    def _rebuild_search_index(self) -> None:
        """Build FTS index from all decrypted entry metadata."""
        self._search.clear()
        self._search.build()

        if not self._unlocked:
            return

        rows = self._db.fetchall(
            "SELECT e.id, e.node_id, e.encrypted_meta, e.encrypted_data, e.dek_id, e.version "
            "FROM entries e WHERE e.is_deleted = 0"
        )

        paths, mine = {}, cache(self._folders_of_mine)
        for row in rows:
            try:
                # The data for field keys (not values — standard search)
                meta, data = self._open_entry(row)
                if (node_path := paths.get(row["node_id"])) is None:
                    node_path = paths[row["node_id"]] = self._build_node_path(row["node_id"], mine)
                self._search.add_entry(
                    entry_id=row["id"],
                    node_id=row["node_id"],
                    node_path=node_path,
                    name=meta.name,
                    field_keys=[f.key for f in data.fields],
                    tags=meta.tags,
                )
            except Exception:
                continue

    def _create_history_snapshot(self, entry_id: str) -> None:
        """Create a history snapshot of an entry before update: its data under
        the key it lies under, as HISTORY_SNAPSHOT (blob_kind=4)."""
        row = self._db.fetchone(
            "SELECT id, encrypted_data, dek_id, node_id, version FROM entries WHERE id = ?",
            (entry_id,),
        )
        if row is None:
            return

        dek_id, dek, text = self._opened(row, self._entry_key, BlobKind.ENTRY_DATA)
        snapshot_id = new_ulid()
        self._db.execute(
            "INSERT INTO entry_history (id, entry_id, encrypted_snapshot, dek_id, changed_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                snapshot_id, entry_id,
                encrypt(text[BlobKind.ENTRY_DATA], dek, ulid_to_bytes(dek_id), ulid_to_bytes(snapshot_id),
                        version=1, blob_kind=BlobKind.HISTORY_SNAPSHOT, enable_padding=True),
                dek_id, int(time.time() * 1000),
            ),
        )
