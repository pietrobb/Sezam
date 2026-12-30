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

R13 i13: the same without any loss. The admin removed the member whose folders
the shared one hangs in (the founder, or who led in between). What such an
account wrote below the first level of its own tree counts for nobody who has
not taken it before, so every new device lacked the shared folder and all in
it, and the devices that had it could neither rename nor move it. One directly
below that account's root is on every device and stays. While the
owner is an active member the folder stays where they put it. Once they are
out, the admin's next push brings it home (``bring_removed_members_folders_home``).
"""

from __future__ import annotations

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import BlobKind, encrypt, parse_envelope
from ..models import NodeMeta, bytes_to_ulid, ulid_to_bytes
from . import outbox, rekey_net
from .dek import KeyDoesNotOpen
from .misplaced import OTHER_KEY_WRITES_META, row_of
from .reseal_plan import confirmed_team
from .schema import row_payload_hash
from .sealed import MAX_OBJECT_VERSION, open_sealed
from .sync_common import logger
from .sync_writers import DEK_SIGNERS_META, IGNORED_WRITES_META, PERSONAL_TREES_META, REFUSED_COPIES_META
from .team_log_state import local_team_state, team_folder_at_or_above

_PER_REQUEST = 100


def _name(dek_mgr, blob: bytes, folder: str, version: int) -> tuple[bytes, bool]:
    """The folder's sealed name, or its id when it does not open here; which."""
    try:
        key = dek_mgr.unlock_dek(bytes_to_ulid(parse_envelope(blob).dek_id))
        return open_sealed(blob, key, folder, version, BlobKind.NODE_META, deleted=False)[0], True
    except (CryptoError, KeyError, ValueError):
        return NodeMeta(name=f"({folder})").to_json(), False


def bring_team_folders_home(db, dek_mgr) -> list[str]:
    """Move the team folders of an admin's vault that hang below another
    account's folder below its own root; their ids. Inside the caller's
    transaction. The caller queues them (one on another account's key goes
    with the re-key the handover owes)."""
    team = local_team_state(db)
    root = db.get_meta("root_node_id")
    if team is None or not teamlog.is_admin(team, db.get_meta("user_id")):
        return []
    try:
        key_id, key = dek_mgr.get_dek_for_node(root)
    except KeyDoesNotOpen:  # SPEC G4: they stay where they are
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
        name, opened = _name(dek_mgr, blob, folder, row["version"])
        if not opened:
            rekey_net.note_stay(db, {**(db.get_meta_json(rekey_net.STAY_META) or {}), folder: version})
        db.execute(
            "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, version = ? WHERE id = ?",
            (root, encrypt(name, key, ulid_to_bytes(key_id), ulid_to_bytes(folder), version,
                           BlobKind.NODE_META), version, folder),
        )
        moved.append(folder)
    if moved:
        logger.warning("%d team folder(s) hung below another account's folder: now below this account's own", len(moved))
    return moved


def _whose_tree(db, team, parent: str | None, ignored: dict) -> str | None:
    """The account below the first level of whose tree lies what is in
    ``parent``: who signed the key of its top folder, or whose own the folder
    right below that one is (PERSONAL_TREES_META). Unknown: None.
    What lies in the top folder itself every device still takes, and it keeps
    the name its owner gave it. ``ignored``: where a folder between them that
    this device refused as well hangs (IGNORED_WRITES_META)."""
    folder, seen, below = parent, set(), None
    while folder is not None and folder not in seen and folder not in team.folders:
        seen.add(folder)
        row = db.fetchone("SELECT parent_id, dek_id FROM nodes WHERE id = ?", (folder,))
        above = row["parent_id"] if row is not None else ignored.get(folder)
        if row is not None and above is None:
            if folder == parent:
                return None
            return ((db.get_meta_json(PERSONAL_TREES_META) or {}).get(below)
                    or (db.get_meta_json(DEK_SIGNERS_META) or {}).get(row["dek_id"]))
        folder, below = above, folder
    return None


def _left_with_their_owner(db, team, signer_of) -> dict[str, tuple[bytes, int, int, str]]:
    """The live team folders lost with a removed account's tree, with no unsent change:
    id -> (name as sealed, its version, version and payload hash the server has).
    Only the tree of an account that led the team and made a key of the folder,
    says the log, and one this device never took (read from the copy the pull
    kept) only as that account signed it (``signer_of``): anybody else, with
    the server, would have the admin move and rename a folder for them."""
    kept = db.get_meta_json(OTHER_KEY_WRITES_META) or {}
    refused = db.get_meta_json(REFUSED_COPIES_META) or {}
    ignored = db.get_meta_json(IGNORED_WRITES_META) or {}
    found = {}
    for folder in sorted(team.folders):
        row = db.fetchone("SELECT parent_id, encrypted_meta, version, is_deleted FROM nodes WHERE id = ?", (folder,))
        if row is None:
            if folder not in kept:
                continue
            row = {**row_of(kept[folder], ""), "parent_id": kept[folder].get("parent_ref"), "is_deleted": 0}
            author = signer_of(kept[folder])
        else:
            author = None
        owner = _whose_tree(db, team, row["parent_id"], ignored)
        if (row["is_deleted"] or outbox.has_write(db, folder) or author not in (None, owner)
                or owner not in {maker for _, maker in team.folders[folder]} or team.members[owner].active):
            continue
        blob = bytes(row["encrypted_meta"])
        # The server may hold a newer copy, refused here: the write goes above that one.
        there = refused.get(folder) or [0, ""]
        if there[0] < row["version"]:
            there = [row["version"], row_payload_hash(blob, None)]
        found[folder] = (blob, row["version"], *there)
    return found


def bring_removed_members_folders_home(client) -> list[str]:
    """At the end of an admin's push: put the team folders that hang in a
    removed account's tree below this account's own root; their ids.

    As bring_home.py: sent first, never written here, so a refusal leaves no
    conflict. Another device of the admin's may have been first: its copy comes
    with the next pull, hangs below an active account, and nothing is due."""
    db, dek_mgr = client._db, client._dek_mgr
    came: list[str] = []
    try:
        team, root = confirmed_team(db), db.get_meta("root_node_id")
        if (team is None or root is None or not teamlog.is_admin(team, client._user_id)
                or not client.team_log_trusted()):
            return []
        objects, unnamed = [], {}
        left = _left_with_their_owner(db, team, client._signer_id)
        for folder, (blob, sealed_at, version, payload_hash) in left.items():
            if version >= MAX_OBJECT_VERSION:
                continue
            name, opened = _name(dek_mgr, blob, folder, sealed_at)
            if not opened:
                unnamed[folder] = version + 1
            key_id, key = dek_mgr.get_dek_for_node(root)
            objects.append({
                **client._make_sync_object(
                    folder, "node", encrypt(name, key, ulid_to_bytes(key_id), ulid_to_bytes(folder), version + 1,
                                            BlobKind.NODE_META), parent_ref=root, version=version + 1),
                "base_version": version, "base_payload_hash": payload_hash,
            })
        for start in range(0, len(objects), _PER_REQUEST):
            resp = client._request("POST", "/api/sync", {
                "objects": objects[start:start + _PER_REQUEST], "atomic_batch": False,
                "key_epoch": int(db.get_meta("key_epoch") or "0"),
            }, auth=True) or {}
            came += [done["id"] for done in resp.get("accepted") or []]
            if resp.get("conflicts"):
                logger.warning("Shared folders of a removed member stay where they are: %s", resp["conflicts"])
        if came:
            client.pull()
            with db.transaction():
                rekey_net.note_stay(db, {
                    **(db.get_meta_json(rekey_net.STAY_META) or {}),
                    **{folder: version for folder, version in unnamed.items() if folder in came}})
    except (CryptoError, KeyError, RuntimeError, OSError) as exc:
        logger.warning("Shared folders of a removed member wait for the next sync: %s", exc)
    if came:
        logger.warning("%d shared folder(s) hung in a removed member's folders: now below this account's own", len(came))
    return came
