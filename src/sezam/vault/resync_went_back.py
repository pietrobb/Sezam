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

A folder whose server copy a full resync refuses on its own (not one only
below a refused folder, nor one held back for a folder it does not know),
at a version below the copy this device held of it, confirmed by a server
and not changed here since, is the server's going back on that folder.
This device's copy stays and goes up again, sealed one version above it on
the folder's current key, as R16-N8 sends this device's own copies: what
another device of the account wrote and this device took is that same
account's. Only where the team log lets this account write: the server and
every device judge the copy it sends by the same rule. A newer server copy
the pass refused is not the server going back and stays refused (R18-H3: an
edit here supersedes it), unless this device's own copies wait below it
(to_send_again): then it goes back whatever its version, as those copies
do (R16-N8).
"""

from __future__ import annotations

from .. import teamlog
from ..crypto.aead import parse_envelope
from ..models import bytes_to_ulid
from . import outbox
from .rekey_trash import refused_folder_above, refused_for_good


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


def _name_key(db, folder_id: str) -> str:
    row = db.fetchone("SELECT encrypted_meta FROM nodes WHERE id = ?", (folder_id,))
    return bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)


def to_send_again(client, confirmed: dict[str, int], unauthorized: set, objects: list[dict],
                  served_keys: set, waiting: set) -> dict[str, dict]:
    """id -> the server's copy, of the folders the server went back on that
    this device sends again (it keeps them; see the module): their name's
    key is one the server serves or this device holds. In the full
    resync's transaction, after its judgement.

    ``waiting``: this device's own copies kept below a refused folder
    (_kept_below_a_refused_folder). The folder refused on its own above each
    goes back from here whatever its version, as R16-N8 sends this device's
    own copies back over a refused one: else those copies waited for a
    folder no device sends again (the server's copy newer than every
    device's, written by an account the log refuses there)."""
    db = client._db
    team = client.team_state()
    # Not over a copy the log may take yet (review 3 B1): those copies wait for it.
    blocking = {folder for obj_id in waiting
                if refused_for_good(client, team, folder := refused_folder_above(db, obj_id))}

    def key_kept(folder_id: str) -> bool:
        key = _name_key(db, folder_id)
        return key in served_keys or db.fetchone(
            "SELECT 1 FROM key_store WHERE id = ? AND state = 'held'", (key,)) is not None

    return {
        obj["id"]: obj for obj in objects
        if obj["id"] in unauthorized and obj["id"] in confirmed
        and (int(obj.get("version") or 0) < confirmed[obj["id"]] or obj["id"] in blocking)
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
        client._rebase_local(obj_id, "node", max(version, confirmed[obj_id]), server_copy.get("payload_hash"))
        client._set_base(obj_id, version, server_copy.get("payload_hash"))
