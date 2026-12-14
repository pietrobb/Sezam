"""Read a vault (or a backup of one) an older Sezam made.

Review 13 of 06c2adf, recommendation 2: this version opens only its own
schema (R11 part 3), so a vault or 'sezam export --format backup' file of an
older version was only refused, and the changes it never sent were lost with
it. The schema version a vault stores (vault_meta.schema_version; none = 1)
is the backup's format version. This reader opens schema 1 (the public
release d14d368) up to the version before this one, read-only, with that
vault's master password, and gives its folders and entries in plaintext;
import_older_vault() writes them into today's vault as local changes.

Only what the older vault's own password opens is read (keys under its KEK);
a team folder's key held by an envelope is not, and is reported as
unreadable, never left out silently.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import BlobKind, decrypt, decrypt_dek_wrap, decrypt_keypair_wrap, parse_envelope
from ..crypto.kdf import Argon2Params, derive_kek
from ..models import EntryData, EntryMeta, NodeMeta, bytes_to_ulid, ulid_to_bytes
from .schema import SCHEMA_VERSION, UPGRADABLE_FROM

OLDEST_READABLE = 1


class OlderVaultError(Exception):
    """Not an older vault this reader opens, or the wrong password."""


@dataclass
class OlderFolder:
    id: str
    parent_id: Optional[str]
    name: str
    unsent: bool
    deleted: bool


@dataclass
class OlderEntry:
    id: str
    node_id: str
    name: str
    fields: list[dict]
    tags: list[str]
    unsent: bool
    deleted: bool


@dataclass
class OlderVault:
    schema_version: int
    root_id: Optional[str]
    folders: dict[str, OlderFolder] = field(default_factory=dict)
    entries: list[OlderEntry] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)  # ids no key here opens


def _in_memory(path: Path) -> sqlite3.Connection:
    """A copy in memory: the file (and its -wal) is only read."""
    try:
        source = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise OlderVaultError(f"{path} cannot be opened: {exc}") from exc
    copy = sqlite3.connect(":memory:")
    try:
        source.backup(copy)
    except sqlite3.DatabaseError as exc:
        copy.close()
        raise OlderVaultError(f"{path} is not a Sezam vault: {exc}") from exc
    finally:
        source.close()
    copy.row_factory = sqlite3.Row
    return copy


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def _unsent_ids(conn: sqlite3.Connection) -> set[str]:
    """Schema 1 marked a change not yet on the server with is_dirty; later
    ones queue it in the outbox."""
    if "is_dirty" in _columns(conn, "nodes"):
        return {r[0] for t in ("nodes", "entries")
                for r in conn.execute(f"SELECT id FROM {t} WHERE is_dirty = 1")}
    if _columns(conn, "outbox"):
        return {r[0] for r in conn.execute("SELECT object_id FROM outbox WHERE kind = 'write'")}
    return set()


def read_older_vault(path: str | Path, password: str) -> OlderVault:
    path = Path(path)
    conn = _in_memory(path)
    try:
        if not _columns(conn, "vault_meta"):
            raise OlderVaultError(f"{path} is not a Sezam vault")
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM vault_meta")}
        try:
            version = int(meta.get("schema_version") or 1)
        except ValueError:
            version = None
        if version is None or version > SCHEMA_VERSION:
            raise OlderVaultError(
                f"{path} has schema version {meta.get('schema_version')}: a newer Sezam made it."
            )
        if version in (SCHEMA_VERSION, UPGRADABLE_FROM):
            raise OlderVaultError(
                f"{path} is of this Sezam's own version: open it with 'sezam restore'."
            )
        if version < OLDEST_READABLE:
            raise OlderVaultError(f"{path} has schema version {version}, older than this reader's.")
        try:
            params = Argon2Params.from_dict(json.loads(meta["argon2_params"]))
            kek = derive_kek(password, bytes.fromhex(meta["argon2_salt"]), params)
            user_id = meta["user_id"]
            encrypted_keypair = bytes.fromhex(meta["encrypted_keypair"])
        except (KeyError, TypeError, ValueError) as exc:
            raise OlderVaultError(f"{path} lacks its keys: {exc}") from exc
        try:
            decrypt_keypair_wrap(encrypted_keypair, kek, ulid_to_bytes(user_id))[:] = b""
        except CryptoError as exc:
            raise OlderVaultError("Wrong master password for this vault; nothing was read.") from exc
        return _read(conn, version, kek, meta.get("root_node_id"))
    finally:
        conn.close()


def _read(conn: sqlite3.Connection, version: int, kek: bytearray, root_id: Optional[str]) -> OlderVault:
    deks: dict[str, bytearray] = {}
    for row in conn.execute("SELECT id, encrypted_dek, version FROM deks"):
        try:
            deks[row["id"]] = decrypt_dek_wrap(
                bytes(row["encrypted_dek"]), kek, ulid_to_bytes(row["id"]), row["version"] or 1
            )
        except CryptoError:
            continue  # a team key: its envelope is not opened here
    unsent = _unsent_ids(conn)
    found = OlderVault(schema_version=version, root_id=root_id)

    def opened(blob: bytes, object_id: str, object_version: int, kind: BlobKind) -> Optional[bytes]:
        dek = deks.get(bytes_to_ulid(parse_envelope(blob).dek_id))
        if dek is None:
            return None
        try:
            return decrypt(blob, dek, ulid_to_bytes(object_id), object_version, expected_blob_kind=kind)
        except (CryptoError, ValueError):
            return None

    for row in conn.execute("SELECT id, parent_id, encrypted_meta, version, is_deleted FROM nodes"):
        plain = opened(bytes(row["encrypted_meta"]), row["id"], row["version"], BlobKind.NODE_META)
        if plain is None:
            found.unreadable.append(row["id"])
            continue
        found.folders[row["id"]] = OlderFolder(
            row["id"], row["parent_id"], NodeMeta.from_json(plain).name,
            row["id"] in unsent, bool(row["is_deleted"]),
        )
    for row in conn.execute(
        "SELECT id, node_id, encrypted_meta, encrypted_data, version, is_deleted FROM entries"
    ):
        meta = opened(bytes(row["encrypted_meta"]), row["id"], row["version"], BlobKind.ENTRY_META)
        data = opened(bytes(row["encrypted_data"]), row["id"], row["version"], BlobKind.ENTRY_DATA)
        if meta is None or data is None:
            found.unreadable.append(row["id"])
            continue
        entry_meta = EntryMeta.from_json(meta)
        found.entries.append(OlderEntry(
            row["id"], row["node_id"], entry_meta.name,
            [f.to_dict() for f in EntryData.from_json(data).fields],
            list(entry_meta.tags or []), row["id"] in unsent, bool(row["is_deleted"]),
        ))
    for raw in deks.values():
        raw[:] = bytes(len(raw))
    return found


def _same_fields(a: list[dict], b: list[dict]) -> bool:
    from ..models import EntryField

    return [EntryField.from_dict(f).to_dict() for f in a] == [EntryField.from_dict(f).to_dict() for f in b]


def import_older_vault(vault, older: OlderVault, everything: bool = False) -> dict:
    """Write the older vault's unsent changes (``everything``: all its folders
    and entries) into the unlocked ``vault`` as local changes, sent on the
    next push. An object today's vault holds (same id: pulled from the
    server it was sent to) is updated in place; one it lacks is created, its
    folders with it. A deletion or a move is listed, not applied."""
    root = vault.db.get_meta("root_node_id")
    live_nodes = {r["id"] for r in vault.db.fetchall("SELECT id FROM nodes WHERE is_deleted = 0")}
    live_entries = {
        r["id"]: r["node_id"]
        for r in vault.db.fetchall("SELECT id, node_id FROM entries WHERE is_deleted = 0")
    }
    report: dict[str, list[str]] = {
        "created_folders": [], "renamed_folders": [], "created_entries": [],
        "updated_entries": [], "not_applied": [], "unreadable": list(older.unreadable),
    }
    mapped = {older.root_id: root} if older.root_id else {}

    def folder(folder_id: Optional[str]) -> str:
        if folder_id is None:
            return root
        if folder_id in mapped:
            return mapped[folder_id]
        if folder_id in live_nodes:
            mapped[folder_id] = folder_id
            return folder_id
        old = older.folders.get(folder_id)
        if old is None or old.deleted:
            report["not_applied"].append(f"{folder_id}: its folder is gone; put in the root")
            mapped[folder_id] = root
            return root
        mapped[folder_id] = vault.create_node(old.name, folder(old.parent_id))
        report["created_folders"].append(old.name)
        return mapped[folder_id]

    for old in older.folders.values():
        if old.id == older.root_id or not (everything or old.unsent):
            continue
        if old.deleted:
            report["not_applied"].append(f"folder {old.name}: deleted in the older vault")
        elif old.id in live_nodes:
            if vault.read_node(old.id)["name"] != old.name:
                vault.rename_node(old.id, old.name)
                report["renamed_folders"].append(old.name)
        else:
            folder(old.id)
    for old in older.entries:
        if not (everything or old.unsent):
            continue
        if old.deleted:
            report["not_applied"].append(f"entry {old.name}: deleted in the older vault")
        elif old.id in live_entries:
            current = vault.read_entry(old.id, audit=False)
            if current["name"] != old.name or not _same_fields(current["fields"], old.fields):
                vault.update_entry(old.id, name=old.name, fields=old.fields, tags=old.tags)
                report["updated_entries"].append(old.name)
            if live_entries[old.id] != mapped.get(old.node_id, old.node_id):
                report["not_applied"].append(f"entry {old.name}: moved in the older vault")
        else:
            vault.create_entry(folder(old.node_id), old.name, old.fields, tags=old.tags)
            report["created_entries"].append(old.name)
    return report
