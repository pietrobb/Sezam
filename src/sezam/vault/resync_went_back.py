"""A folder the server went back on goes back up from a device that held it newer.

R13 d14-sa review 2 (B3, review 1's V2). The phone removed member Bob: the
re-key sealed the team folder F and Bob's subfolder Sub in it again. A
restore then served Bob's copy of Sub from before the re-key, sealed with
F's retired key and signed by a removed member, and the item below it at
the phone's newer edit. The laptop's full resync refused that Sub on its own
and the item below it; the laptop held Sub newer, as the phone had sent it,
but only this device's own copies went back (R16-N8). The phone's delta
pulls never saw the restored Sub again, so no device ever sent it: the
server kept Bob's copy for good, every device's own copy of what was below
it waited, and the laptop showed its older copy of the item while the phone
showed its edit, with nothing named.

A folder whose server copy a full resync refuses, at a version below the
copy this device held of it, confirmed by a server and not changed here
since, is the server's going back on that folder.
This device's copy stays and goes up again, sealed one version above it on
the folder's current key, as R16-N8 sends this device's own copies: what
another device of the account wrote and this device took is that same
account's. Only where the team log lets this account write: the server and
every device judge the copy it sends by the same rule. A newer server copy
the pass refused is not the server going back and stays refused (R18-H3: an
edit here supersedes it), unless the pass refused it on its own and no team
log will take it (rekey_trash.refused_for_good): then it goes back whatever
its version, as R16-N8 sends this device's own copies back over a refused
one.

R13 d14-sa review 4 (B1). Before, only when this device's own copies
waited below it (review 2's rule, which this one covers). A restore lost the
laptop's downgrade of Carol (write to read, which re-keyed F and Sub); the
laptop had renamed Sub and not sent it; Carol renamed Sub on the retired
key. The laptop's full resync kept its rename in the saved copy (rule
(b)), the phone held Sub confirmed as the laptop's re-key, Carol's copy was
not older, and no copy of the phone's own waited below: no device ever
sent Sub, and an edit of the item below it stayed queued for good with
'sezam push' named and sending nothing. A copy only below a refused folder,
or held for a folder this device does not know, was never judged (it can
be another device's change made where it may write): it is not sent over
whatever its version; once its folder is let in, the pull judges it.
"""

from __future__ import annotations

from typing import Optional

from .. import teamlog
from ..crypto.aead import parse_envelope
from ..models import bytes_to_ulid
from . import outbox
from .misplaced import folder_served_in, opens_whole, row_of
from .rekey_trash import refused_for_good
from .schema import row_payload_hash
from .sync_common import logger
from .sync_writers import BELOW_REFUSED_WRITES_META, DEFERRED_WRITES_META, _sealing_dek_id


def confirmed_folders(db) -> dict[str, int]:
    """Before the full resync: id -> version of the folders this device
    holds as a server holds or held them: no queued write (no unsent work,
    which stays in the saved copy, rule (b)). A row a full resync left in
    place of the server's copy (RESYNC_LEFT_UNSENT_META) is one whose copy
    the pass holds back for its signer's key, never refused here. This
    device's own sent copies are R16-N8's."""
    return {
        row["id"]: row["version"] for row in db.fetchall(
            f"SELECT n.id, n.version FROM nodes n WHERE NOT {outbox.queued('n')} AND NOT EXISTS "
            "(SELECT 1 FROM object_sent_version v WHERE v.object_id = n.id AND v.version = n.version)"
        )
    }


def accepted_copies(db) -> dict[str, dict[str, int]]:
    """Before the full resync: {table: {id: version}} of the live folders and
    items held, without the ones changed here and not sent (rule (b): they
    are in the saved copy). One the resync before queued is none of them:
    put_back_for_resync took it back first."""
    return {
        table: {row["id"]: row["version"] for row in db.fetchall(
            f"SELECT id, version FROM {table} WHERE is_deleted = 0 AND {outbox.not_queued(table)}")}
        for table in ("nodes", "entries")
    }


def keep_of_a_writer_out(client, accepted: dict, unauthorized: set, server_copies: dict) -> dict[str, dict[str, int]]:
    """Of ``accepted``, what the log's admin keeps and sends over the server's
    refused copy, {table: {id: version}}: that copy is under a replaced key of
    a folder its signer may no longer write (removed, or lowered). No log will
    take it and no device of theirs brings it. In the full resync's
    transaction.

    R13 restore-2. The page removed Carol (F: K1 to K2) and the server went
    back to a backup from before: her items are on K1 there. An admin's device
    that never held them made K3, and every full resync after it dropped them
    though it held them. What goes up is what this device had taken while she
    could write, never the refused copy.

    A deletion is refused in the same way in ordinary use: no re-key seals a
    tombstone again, so what she deleted before her removal stays under the
    replaced key (review 2, B1). It stands, unless the server lacks one of the
    folder's keys from the deletion's own on: then she may have deleted after
    the restore. A live copy needs no lost key: the device that holds that
    key may have sent it again since.

    So does a copy below another team folder than that of its key (int10-d):
    her last edit, sent while another device moved the folder it was in. The
    device that re-keyed judged it before her removal and brings it home
    (bring_home.py); what is held here is older. One that does not open whole
    comes home nowhere and stands for nothing."""
    team = client.team_state()
    kept: dict[str, dict[str, int]] = {"nodes": {}, "entries": {}}
    if team is None or not teamlog.is_admin(team, client._user_id):
        return kept
    for table, rows in accepted.items():
        for object_id in unauthorized & set(rows):
            served = server_copies[object_id]
            key = _sealing_dek_id(served)
            folder = team.dek_index.get(key, (None,))[0]
            if (folder is None or teamlog.key_generation(team, folder, key)[0] != "old"
                    or teamlog.may_write(team, folder, client._signer_id(served))):
                continue
            since = [k for k, _author in team.folders[folder][team.dek_index[key][1]:]]
            stands = served.get("is_deleted") or (
                folder_served_in(client._db, team, list(server_copies.values()), served) not in (None, folder)
                and opens_whole(client._dek_mgr, row_of(served, key), key))
            if stands and all(k in server_copies for k in since):
                continue
            kept[table][object_id] = rows[object_id]
    return kept


def confirmed_copies(client, sent: set[str], served: list[dict]) -> list[dict]:
    """R13 i9: of a restored copy, what another device wrote (not in ``sent``)
    and this account may write, for lost_by_server: on a key of its own, or on
    a team folder's current key that the server holds or gets with it. It
    stayed on this device alone, and nothing said so."""
    team, me = client.team_state(), client._user_id
    foreign = set(client._db.get_meta_json("foreign_dek_ids") or [])
    served_keys = {obj["id"] for obj in served if obj.get("object_type") == "dek" and not obj.get("is_deleted")}
    copies = []
    for row in client._db.fetchall(
        "SELECT n.id, n.version, n.is_deleted, n.encrypted_meta AS meta, NULL AS data, n.dek_id AS key "
        f"FROM nodes n WHERE NOT {outbox.queued('n')} UNION ALL "
        "SELECT e.id, e.version, e.is_deleted, e.encrypted_meta, e.encrypted_data, COALESCE(e.dek_id, n.dek_id) "
        f"FROM entries e JOIN nodes n ON n.id = e.node_id WHERE NOT {outbox.queued('e')}"
    ):
        folder = team.dek_index.get(row["key"], (None,))[0] if team is not None else None
        if row["id"] in sent or (row["key"] in foreign and (folder is None or row["key"] not in served_keys)):
            continue
        if folder is not None and (teamlog.current_key(team, folder) != row["key"]
                                   or not teamlog.may_write(team, folder, me)):
            continue
        copies.append({"id": row["id"], "version": row["version"], "is_deleted": row["is_deleted"],
                       "payload_hash": row_payload_hash(row["meta"], row["data"])})
    return copies


def _team_folder_lets_write(client, team, folder_id: str) -> bool:
    """The team log lets this account write ``folder_id``: the first team
    folder above it (itself included) in the rows held here, as the core
    walks it (authority::team_folder_above). In no team folder nothing goes
    back: outside them the log's admin writes (a role handed over leaves
    this account the folders and no write there), and a member's personal
    tree is its own keys'."""
    if team is None:
        return True  # one account: no one else writes here
    parents = {row["id"]: row["parent_id"] for row in client._db.fetchall("SELECT id, parent_id FROM nodes")}
    folder = teamlog.team_folder_above(team, parents, folder_id)
    return folder is not None and teamlog.may_write(team, folder, client._user_id)


def resend_refused(client, server_copy: dict, objects: list[dict]) -> bool:
    """web-p7 review 7 B2: the server refuses this device's copy of a folder
    or item sent over ``server_copy`` (the full resync's snapshot,
    ``objects``): it leaves the team folder the server's copy is in, judged
    in the server's tree (the snapshot's folders over the rows held here),
    for another one, and the log does not let this account write the folder
    it leaves (core move_refusal, as the server judges the push). Alice, who
    may write Fin and not Ops, under Carol's forged move of her S2 into Ops:
    R16-N8 queued her own S2 again on every full resync, and the server
    refused it for good. Kept as it is held here, not queued (a writer of
    both folders still sends it back). The server's parents decide only
    that nothing is sent."""
    team = client.team_state()
    if team is None:
        return False
    db = client._db
    table, column = ("nodes", "parent_id") if server_copy.get("object_type") == "node" else ("entries", "node_id")
    row = db.fetchone(f"SELECT {column} AS parent FROM {table} WHERE id = ?", (server_copy["id"],))
    if row is None:
        return False
    held = {r["id"]: r["parent_id"] for r in db.fetchall("SELECT id, parent_id FROM nodes")}
    served = {**held, **{o["id"]: o.get("parent_ref") for o in objects if o.get("object_type") == "node"}}

    def team_folder(parents: dict, parent) -> Optional[str]:
        return None if parent is None else teamlog.team_folder_above(team, parents, parent)

    left, into = team_folder(served, server_copy.get("parent_ref")), team_folder(held, row["parent"])
    return left != into and teamlog.move_refusal(team, client._user_id, left, into) is not None


def _name_key(db, folder_id: str) -> str:
    row = db.fetchone("SELECT encrypted_meta FROM nodes WHERE id = ?", (folder_id,))
    return bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)


def to_send_again(client, confirmed: dict[str, int], unauthorized: set, objects: list[dict],
                  served_keys: set) -> dict[str, dict]:
    """id -> the server's copy, of the folders the server went back on that
    this device sends again (it keeps them; see the module): their name's
    key is one the server serves or this device holds. In the full
    resync's transaction, after its judgement.

    A folder the pass refused on its own that no team log will take
    (refused_for_good) goes back from here whatever its version, as R16-N8
    sends this device's own copies back over a refused one. Review 2 sent
    it only when this device's own copies waited below it (else they waited
    for a folder no device sends again: the server's copy newer than every
    device's, written by an account the log refuses there). Review 4 (B1):
    with no copy of this device's own below it, the other devices' copies
    and the changes made on them waited for good all the same. That rule
    covers review 2's (the folder above the waiting copies is the one
    refused on its own), so it replaced it."""
    db = client._db
    team = client.team_state()
    # Not over a copy never judged (only below a refused folder, or held for
    # an unknown one), nor one the log may take yet (review 3 B1).
    not_judged = set(db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}) | set(
        db.get_meta_json(DEFERRED_WRITES_META) or {})
    on_its_own = set(unauthorized) - not_judged

    def key_kept(folder_id: str) -> bool:
        key = _name_key(db, folder_id)
        return key in served_keys or db.fetchone(
            "SELECT 1 FROM key_store WHERE id = ? AND state = 'held'", (key,)) is not None

    return {
        obj["id"]: obj for obj in objects
        if obj["id"] in unauthorized and obj["id"] in confirmed
        and (int(obj.get("version") or 0) < confirmed[obj["id"]]
             or (obj["id"] in on_its_own and refused_for_good(client, team, obj["id"])))
        and _team_folder_lets_write(client, team, obj["id"]) and key_kept(obj["id"])
    }


def send_again(client, went_back: dict[str, dict], confirmed: dict[str, int]) -> None:
    """Seal each kept folder one version above both copies (no other
    device's copy of the version held is met again) on its current key, as
    a change of the server's copy, queued. In the full resync's
    transaction, after the keys are kept. As R18-H3 over a refused copy,
    the base keeps no parent (review 3, B2 R8): the refused copy's parent is
    not where the folder was here, the row's is what a pull judges a later
    copy against (sync_writers _authority_previous)."""
    for obj_id, server_copy in sorted(went_back.items()):
        version = int(server_copy.get("version") or 0)
        client._db.execute("UPDATE nodes SET version = ? WHERE id = ?", (confirmed[obj_id], obj_id))
        try:
            client._rebase_local(obj_id, "node", max(version, confirmed[obj_id]), server_copy.get("payload_hash"))
        except RuntimeError as exc:  # its name does not open: it stays, and stops no full resync
            logger.warning("Folder %s is not sent again: %s", obj_id, exc)
            continue
        client._set_base(obj_id, version, server_copy.get("payload_hash"))
