"""Team folders below a folder only another account can send (R13 i10).

A folder the founder shared hangs below the founder's own root. The founder
handed the admin role over and left; the server then loses its database and
the admin's desktop fills it again. The root is the founder's alone, so the
server never gets it back, and it takes nothing live below a folder it does
not hold: every shared folder and all that is in it stayed on that desktop,
which could not even move or rename them (their names are sealed with the
root's key), and its next full resync dropped them.

The team log names the folder and its key, and the admin answers for it: the
reseed puts it below the admin's own root. Its key, its members and what is in
it stay as they are. Its name does not open here, so it gets its id for one and
the user is told to rename it, as after a re-key (rekey_net).
"""

from __future__ import annotations

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import BlobKind, encrypt, parse_envelope
from ..models import NodeMeta, bytes_to_ulid, ulid_to_bytes
from . import rekey_net
from .sealed import open_sealed
from .sync_common import logger
from .team_log_state import local_team_state, team_folder_at_or_above


def bring_team_folders_home(db, dek_mgr) -> list[str]:
    """Move the team folders of an admin's vault that hang below another
    account's folder below its own root; their ids. Inside the caller's
    transaction. The caller queues them (one on another account's key goes
    with the re-key the handover owes)."""
    team = local_team_state(db)
    root = db.get_meta("root_node_id")
    if team is None or not teamlog.is_admin(team, db.get_meta("user_id")):
        return []
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    moved = []
    for folder in sorted(team.folders):
        row = db.fetchone(
            "SELECT n.encrypted_meta, n.version, p.id AS parent, p.dek_id AS parent_key, "
            "(SELECT MAX(s.version) FROM object_sent_version s WHERE s.object_id = n.id) AS sent "
            "FROM nodes n JOIN nodes p ON p.id = n.parent_id WHERE n.id = ? AND n.is_deleted = 0", (folder,))
        if row is None or row["parent_key"] not in foreign or team_folder_at_or_above(db, team, row["parent"]):
            continue
        blob, version = bytes(row["encrypted_meta"]), max(row["version"], row["sent"] or 0) + 1
        try:
            name_key = dek_mgr.unlock_dek(bytes_to_ulid(parse_envelope(blob).dek_id))
            name = open_sealed(blob, name_key, folder, row["version"], BlobKind.NODE_META, deleted=False)[0]
        except (CryptoError, KeyError, ValueError):
            name = NodeMeta(name=f"({folder})").to_json()
            rekey_net.note_stay(db, {**(db.get_meta_json(rekey_net.STAY_META) or {}), folder: version})
        key_id, key = dek_mgr.get_dek_for_node(root)
        db.execute(
            "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, version = ? WHERE id = ?",
            (root, encrypt(name, key, ulid_to_bytes(key_id), ulid_to_bytes(folder), version,
                           BlobKind.NODE_META), version, folder),
        )
        moved.append(folder)
    if moved:
        logger.warning("%d team folder(s) hung below another account's folder: now below this account's own", len(moved))
    return moved
