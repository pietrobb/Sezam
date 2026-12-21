"""This account's re-key the server took while its team log records were lost.

R13 deep run d15-sa (SecondAdminMachine). Device B of the admin account
removed member m7 and re-keyed folder F1 (K1 -> K2); the server took the batch
and its records (member.remove, folder.key) but the reply was lost. The
server then lost its team log, and device A put back its own copy, which
ended before B's two records. B's batch was later closed as sent (the server
held K2), so nothing ever sent those records again:

- the log named K1 current and m7 a member with write access, while the
  server's F1 and everything below it were sealed with K2, a key no log
  named: every device refused those copies ('sealed with a key the team log
  does not know');
- the re-key had withdrawn m6's envelope of K1 and given them K2, which the
  log did not know: m6 (read access) lost the folder;
- after the admin role went to m6 and m6 removed m7, m6 had to re-key K1,
  which it could no longer open: every sync of m6 raised CryptoError 'No
  authorized team envelope opens this key', and the folder waited for a
  re-key nobody could make.

``put_back_lost_own_rekeys``: the admin's device puts the records back
(INV-7, as log_put_back does for records its own copy holds). Only from what
this account made and the log lets it decide:

- the new key is this account's own (its KEK opens it) and its archive, under
  the new key, opens to exactly the key the log names current for the folder:
  the account's own re-key of that very key;
- the server holds the new key (its word only decides whether to try; the
  records are the admin's own decision and the log's rules judge them);
- only a removal's re-key the log still owes: the archive's removal tag
  (dek.archive_removed, keyed by the new key, which only this account holds)
  names a member the log still lets in, who is removed with it (the re-key
  was this account's removal of them, lost with the log; the server's
  account status, restored with the log, is no proof either way), or one it
  removed who leaves the folder waiting for the re-key. A re-key that removed
  nobody (a handover's) stays as before: another device of the account may
  re-key the same folder meanwhile (pinned SecondAdminMachine@46, @60), and
  the new admin's handover re-key comes again;
- every envelope of the new key this vault holds is for a member the log
  then lets hold it, never for the member it removed; otherwise nothing is
  put back (a key a member the log no longer lets in may hold never becomes
  current; a member granted the new key again, as a readmission does, was
  not left removed).
"""

from __future__ import annotations

import hmac

from nacl.exceptions import CryptoError

from .. import teamlog
from . import pending_states
from .dek import archive_removed
from .reseal_plan import confirmed_team
from .sync_common import logger


def _own_successors(client, team) -> dict[str, bytearray]:
    """{own key the log does not name: the key its own archive says it
    replaced}. Only keys this account's KEK opens (never one held through an
    envelope) and not one this device's pending re-key batch still sends."""
    db, dek_mgr = client._db, client._dek_mgr
    batch_new = set((pending_states.rekey_batch(db).get("dek_map") or {}).values())
    found: dict[str, bytearray] = {}
    for row in db.fetchall(
        "SELECT DISTINCT d.id FROM deks d JOIN dek_archive a "
        "ON a.replaced_by = d.id WHERE d.scope IN ('folder', 'tier2') ORDER BY d.id"
    ):
        new_id = row["id"]
        if new_id in team.dek_index or new_id in batch_new:
            continue
        try:
            # This KEK only: a key held through an envelope is not this account's.
            found[new_id] = dek_mgr.open_replaced_by_own(new_id)
        except (KeyError, CryptoError, ValueError):
            continue
    return found


def _lost_rekey(client, team, folder: str, me: str, successors: dict[str, bytearray]) -> list[list]:
    """The records of this account's re-key of ``folder``'s current key the
    log lacks: [member.remove..., folder.key], or [] when there is none."""
    db, dek_mgr = client._db, client._dek_mgr
    current = teamlog.current_key(team, folder)
    try:
        current_raw = dek_mgr.unlock_dek(current)
    except (KeyError, CryptoError, ValueError):
        return []
    found = [new_id for new_id, replaced in successors.items() if hmac.compare_digest(replaced, current_raw)]
    if len(found) != 1:
        return []
    new_id = found[0]
    new_raw = dek_mgr.unlock_dek(new_id)
    archives = [r["id"] for r in db.fetchall("SELECT id FROM dek_archive WHERE replaced_by = ?", (new_id,))]
    tagged = {
        user_id for user_id in team.members
        if user_id != me and any(archive_removed(archive_id, new_id, bytes(new_raw), user_id) for archive_id in archives)
    }
    removed = sorted(user_id for user_id in tagged if team.members[user_id].active)
    if not removed and not tagged & set(team.stale.get(folder, ())):
        # Only a removal's re-key the log still owes: one that removed nobody
        # the log lets in (a handover's, untagged) stays as before.
        return []
    holders = {
        r["user_id"] for r in db.fetchall(
            "SELECT DISTINCT user_id FROM access_envelopes WHERE dek_id = ? AND user_id != ?", (new_id, me))
    }
    if any(
        user_id in removed or not (team.access.get(folder, {}).get(user_id) or teamlog.is_admin(team, user_id))
        for user_id in holders
    ):
        return []
    reply = client._request("POST", "/api/objects/held", {"ids": [new_id]}, auth=True) or {}
    if not any(
        obj.get("id") == new_id and obj.get("object_type") == "dek" and not obj.get("is_deleted")
        for obj in reply.get("objects") or []
    ):
        return []
    return [["member.remove", {"user_id": user_id}] for user_id in removed] + [
        ["folder.key", {"folder": folder, "dek_id": new_id, "prev_dek_id": current}]
    ]


def put_back_lost_own_rekeys(client) -> int:
    """Queue the records of this account's re-keys the server's team log lost
    (see the module docstring). Only on a device of the log's admin; returns
    the folders put back."""
    db, me = client._db, client._user_id
    team = confirmed_team(db) if client._dek_mgr is not None else None
    if team is None or not teamlog.is_admin(team, me) or not client.team_log_trusted(team):
        return 0
    successors = _own_successors(client, team)
    if not successors:
        return 0
    pending = client.pending_team_changes()
    queued = {data.get("folder") for kind, data in pending if kind == "folder.key"}
    # One removal re-keyed every folder of the member: removed once.
    removing = {data.get("user_id") for kind, data in pending if kind == "member.remove"}
    put_back = 0
    try:
        for folder in sorted(set(team.folders) - queued):
            changes = [
                change for change in _lost_rekey(client, team, folder, me, successors)
                if change[0] != "member.remove" or change[1]["user_id"] not in removing
            ]
            if not changes:
                continue
            try:
                client.queue_team_changes(changes)
            except teamlog.TeamLogError as exc:
                logger.warning("The re-key of folder %s the server's team log lost stays out: %s", folder, exc)
                continue
            logger.warning(
                "Put back the re-key of folder %s that the server's team log lost (%s)",
                folder, ", ".join(kind for kind, _ in changes),
            )
            put_back += 1
            successors.pop(changes[-1][1]["dek_id"], None)
            removing |= {data["user_id"] for kind, data in changes if kind == "member.remove"}
    finally:
        for raw in successors.values():
            raw[:] = bytes(len(raw))
    return put_back
