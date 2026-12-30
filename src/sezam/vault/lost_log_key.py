"""A folder key the team log names current that no admin can get any more.

R13 d12-sa1 (review). An interim admin (the role handed over, then back)
re-keyed a team folder: the log names their key current. The server went
back to a backup from before the handover; the devices put the log back
(INV-7). The interim admin's device kept the key (the log names it), but a
member sends neither a folder key nor an envelope, so the server refused
both on every push. The admin never held that key, or held it only through
the handover's envelope, which the restored server lost. The folder's items
on the server stayed sealed with the key before it: every device refuses
them ('sealed with an old key generation') and a member who read them
before the restore no longer can. Nothing re-keyed the folder: the re-key
after a handover (revocation.finish_handover_rekeys) waited for a key that
could not come, and no pending state named it.

R13 restore-2: the same with any key no device can send again. The admin's
page removed a member and re-keyed the folder; the server went back to a
backup before any desktop had synced; the page (which sends no key again) or
a member's device put the log back. Nobody could write the folder any more.

``lost_log_keys``: the admin's device sees that the key is lost and makes the
folder's next key from the generation it holds, which is the one the
server's copies are sealed with. The folder.key record names the log's
current key as the one it replaces, as the log's rules ask. A device that
comes back later with the lost key holds an earlier generation: what it wrote
under it is sealed again as after any re-key.

``forget_superseded_own_keys``: the interim admin's device stops offering a
key of its own that the server refused, once the log has moved past it.
"""

from __future__ import annotations

from nacl.exceptions import CryptoError

from .. import teamlog
from . import outbox, pending_states
from .sync_common import REFUSED_DEKS_META, logger
from .reseal_plan import confirmed_team

# Same as server/app/routers/sync_held.py MAX_HELD_IDS.
_HELD_IDS_PER_REQUEST = 200


def lost_log_keys(vault, client, team) -> dict[str, str]:
    """{current key of a folder: the earlier key of it held here}, for team
    folders whose current key is lost: this device does not hold it and the
    server holds no key object of it at all. Call as the log's admin
    (finish_lost_key_rekeys checked).

    The server's word decides only whether a re-key is tried. That re-key is
    an ordinary atomic batch built on the copies held here: a server that
    still holds newer copies refuses it as any batch built on stale ones.
    A key the server holds in any form (the handover's envelope has not been
    pulled yet, or was lost alone) is not lost here: the re-key waits as
    before. An unreachable server raises; nothing is guessed.
    """
    db = vault.db
    held: dict[str, str] = {}
    for folder in sorted(team.folders):
        current = teamlog.current_key(team, folder)
        if db.fetchone("SELECT 1 FROM deks WHERE id = ?", (current,)) is not None:
            continue
        # R13 d26-sa: a deleted folder too, its trash is on the earlier key.
        row = db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))
        earlier = row["dek_id"] if row is not None else None
        if earlier is None or team.dek_index.get(earlier, (None,))[0] != folder:
            continue
        if teamlog.key_generation(team, folder, earlier)[0] != "old":
            continue
        # Nothing here is under the lost key (a copy this device cannot open).
        if db.fetchone(
            "SELECT 1 FROM nodes WHERE dek_id = ? UNION ALL SELECT 1 FROM entries WHERE dek_id = ? LIMIT 1",
            (current, current),
        ) is not None:
            continue
        try:
            vault.dek_mgr.unlock_dek(earlier)
        except (KeyError, CryptoError, ValueError):
            continue
        held[current] = earlier
    lost = dict(held)
    ids = sorted(held)
    for start in range(0, len(ids), _HELD_IDS_PER_REQUEST):
        chunk = ids[start:start + _HELD_IDS_PER_REQUEST]
        reply = client._request("POST", "/api/objects/held", {"ids": chunk}, auth=True) or {}
        for obj in reply.get("objects") or []:
            lost.pop(obj.get("id"), None)
    if lost:
        logger.warning(
            "%d team folder(s) are on a key that the server lost and this device never "
            "held; they are re-keyed from the key before it", len(lost),
        )
    return lost


def forget_superseded_own_keys(client) -> set[str]:
    """Folder keys of this account that can never be sent: made as an
    interim admin, refused by the server since (a member sends no folder
    key: REFUSED_DEKS_META), and by now an earlier generation in the
    verified team log. Returned so that the push leaves them out; before,
    key and envelopes were sent and refused on every push for good.

    The envelopes of such a key sealed here go (they give a key nothing
    current is sealed with). The key itself is dropped when nothing here
    refers to it; one a stale row here is still sealed with stays, unsent.

    Not touched: a key the log still names current (the role may come back
    to this account, and with it the right to send it), and every key while
    this account is the log's admin (it sends them:
    sync_resync._own_keys_the_log_names).
    """
    db = client._db
    refused = list(db.get_meta_json(REFUSED_DEKS_META) or [])
    team = confirmed_team(db) if refused else None
    if team is None or client._dek_mgr is None or teamlog.is_admin(team, client._user_id):
        return set()
    superseded = [
        dek_id for dek_id in refused
        if (folder := team.dek_index.get(dek_id, (None,))[0]) is not None
        and teamlog.key_generation(team, folder, dek_id)[0] == "old"
    ]
    envelopes = [
        row["id"] for dek_id in superseded for row in db.fetchall(
            "SELECT id FROM access_envelopes WHERE dek_id = ? AND created_by = ?", (dek_id, client._user_id))
    ]
    dropped = [
        dek_id for dek_id in superseded
        if db.fetchone("SELECT 1 FROM deks WHERE id = ? AND node_id IS NULL", (dek_id,)) is not None
        and db.fetchone(
            "SELECT 1 FROM nodes WHERE dek_id = ? UNION ALL SELECT 1 FROM entries WHERE dek_id = ? "
            "UNION ALL SELECT 1 FROM entry_history WHERE dek_id = ? "
            "UNION ALL SELECT 1 FROM access_envelopes WHERE dek_id = ? AND created_by <> ? LIMIT 1",
            (dek_id, dek_id, dek_id, dek_id, client._user_id),
        ) is None
        and client._dek_mgr.successor_of(dek_id) is None
    ]
    if not envelopes and not dropped or pending_states.rekey_batch(db):
        return set(superseded)  # (a pending batch's rows are its own to settle)
    with db.transaction():
        for envelope_id in envelopes:
            outbox.sent(db, outbox.ENVELOPE, envelope_id)
            db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
            client._push_cache.pop(envelope_id, None)
        for dek_id in dropped:
            # The archive of the key before it, wrapped with this one: sent
            # only with the re-key the restore took.
            db.execute("DELETE FROM dek_archive WHERE replaced_by = ?", (dek_id,))
            db.execute("DELETE FROM deks WHERE id = ?", (dek_id,))
            client._dek_mgr._forget_cached(dek_id)
            client._push_cache.pop(dek_id, None)
        if dropped:
            db.set_meta_json(REFUSED_DEKS_META, [k for k in refused if k not in dropped])
    logger.warning(
        "%d folder key(s) made here as admin that the server refused and the team log has moved "
        "past are no longer sent (%d dropped, %d envelope(s) withdrawn here)",
        len(superseded), len(dropped), len(envelopes),
    )
    return set(superseded) - set(dropped)
