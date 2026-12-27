"""This account's own keys across re-keys, removals and identity rotations.

Part of SyncClient (sync_client.py), split out of sync_rekey.py without a
change of behaviour (review d615826 R6-H: no sync module past its limit).
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import parse_envelope
from ..models import bytes_to_ulid, new_ulid
from . import outbox, pending_states
from .lost_rekey_record import puts_back, removed_and_back
from .rekey_abandon import HELD_OWN_ENVELOPES_META, OWN_LOCAL_ENVELOPES_META
from .sync_common import current_folder_key, queued_for_removal
from .sync_rekey import _MINE
from .team_log_local import local_team_state
from .team_log_state import log_read_once, projected_team_state

logger = logging.getLogger(__name__)

# What _seal_again_what_the_log_keys_do_not_open looked at last (a digest of
# the log's head, this identity and the envelopes): the same again asks nothing.
OWN_ENVELOPES_CHECKED_META = "own_envelopes_checked_against_log"


# Why no key goes by itself to a member the log lets read (_removed_before).
WAS_REMOVED = ", and was removed from the team before"
MAY_BE_REMOVED = ", and a re-key of it left nothing here that says whom it removed, so it may have been them"


def _removal_shown(vault, state, folder: str, user_id: str) -> bool:
    """Whether the log records a removal of ``user_id``, or a re-key of a key
    of ``folder`` carries their tag."""
    from .. import teamlog

    for row in vault._db.fetchall("SELECT body FROM team_log"):
        body = teamlog.parse_body(row["body"])
        if body["type"] == "member.remove" and body["data"]["user_id"] == user_id:
            return True
    # Also past lost re-keys that did not remove them, as rule P looks
    # (refuse_if_removed_is_back): an envelope sealed here would tell it
    # that the admin let them in again.
    chain = [key for key, _author in state.folders[folder]]
    for key in chain:
        chain += [new for new, _archive in vault._dek_mgr._successor_links(key) if new not in chain]
    return any(vault._dek_mgr.removed_from(key, user_id) for key in chain)


class OwnKeysMixin:
    """SyncClient methods: this account's own keys kept, carried and resealed across re-keys and rotations."""

    def _own_items_sealed_with(self, dek_id: str) -> bool:
        """An item of this device's own (unsent, or its write the server
        holds; a deletion too: it stays in the trash) is sealed with ``dek_id``."""
        return dek_id in self._own_item_keys()

    def _own_item_keys(self, held: bool = False) -> set[str]:
        """The keys this device's own items (as ``_own_items_sealed_with``) are
        sealed with; ``held``: the trash here too, whoever wrote it.

        Not another writer's live item: its writer, or the re-key, seals it
        again (R15 test_the_new_admin_rekeys_past_a_deleted_folder: a carried
        key for such an item below a deleted folder re-sent it as a stale
        write, a conflict for good)."""
        keys = set()
        for table in ("nodes", "entries"):
            mine = _MINE.format(t=table)
            for row in self._db.fetchall(
                f"SELECT encrypted_meta FROM {table} WHERE "
                + (f"({mine}) OR {table}.is_deleted = 1" if held else mine)
            ):
                try:
                    keys.add(bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id))
                except ValueError:
                    continue
        return keys

    def rotation_carried_keys(self) -> dict[str, tuple[bytearray, str]]:
        """Keys this device holds only by an envelope to its current identity
        and its own items are sealed with: ``dek_id -> (key copy, level)``.

        Stateful seed (second admin, p503_sa3 failure 1): B rotated the
        account's identity; C, stale, renamed a folder and edited an entry
        under a key a former admin had sealed to the old identity. The
        handback re-key replaced that key and B's rotation reissued only
        current keys, so after C took the rotation over nothing here opened
        the old key again: its unsent edits could never be sealed on the new
        one. Read before the takeover gives the old identity up; the takeover
        seals each to the new identity, kept here (OWN_LOCAL_ENVELOPES_META)
        and released as held own envelopes are."""
        carried: dict[str, tuple[bytearray, str]] = {}
        if self._dek_mgr is None:
            return carried
        with log_read_once(self._db):
            for dek_id in sorted(self._own_item_keys()):
                row = self._db.fetchone(
                    "SELECT access_level FROM access_envelopes WHERE dek_id = ? AND user_id = ? "
                    "ORDER BY access_level = 'write' DESC LIMIT 1", (dek_id, self._user_id))
                if row is None:
                    continue
                try:
                    raw = self._dek_mgr.unlock_dek(dek_id)
                except (CryptoError, RuntimeError, KeyError, ValueError):
                    continue
                if self._dek_mgr.opened_by_envelope(dek_id):
                    carried[dek_id] = (bytearray(raw), row["access_level"])
        return carried

    def carry_held_keys(self, envelopes: list[dict]) -> None:
        """Seal to this account, kept here (OWN_LOCAL_ENVELOPES_META, never
        sent), the key of each of ``envelopes`` - this account's, from another
        member, about to be withdrawn or to lose its sender's authority - that
        an item here, the trash too, is sealed with.

        Stateful seed (second admin, p509 sa2): a former admin's re-key had
        given the account a folder key only by envelope. B's re-key of the
        folder before removing that admin withdrew the envelope and left the
        trash there on the old key; the removal then took the sender's
        authority from every copy. B's trash and A's unsent restore of the
        folder never opened again. A key opens through this copy only as the
        log lets an admin open it (envelope_valid, superseded_envelope_valid:
        the folder's current key held), and goes as the takeover's do
        (_release_held_own_envelopes)."""
        if self._dek_mgr is None or self._keypair is None:
            return
        wanted = sorted({
            env["dek_id"] for env in envelopes
            if env.get("user_id") == self._user_id and env.get("created_by") not in (None, self._user_id)
        })
        if not wanted:
            return
        carried = self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
        have = {item["dek_id"] for item in carried if item.get("created_by") == self._user_id}
        held = self._own_item_keys(held=True)
        from ..crypto.envelope_crypto import create_envelope

        added = []
        for dek_id in wanted:
            if dek_id in have or dek_id not in held:
                continue
            try:
                raw = self._dek_mgr.unlock_dek(dek_id)
            except (CryptoError, RuntimeError, KeyError, ValueError):
                continue
            if not self._dek_mgr.opened_by_envelope(dek_id):
                continue  # the account's own key: its KEK opens it
            level = next((env.get("access_level") for env in envelopes if env.get("dek_id") == dek_id), "write")
            added.append({
                "id": new_ulid(), "dek_id": dek_id, "user_id": self._user_id,
                "created_by": self._user_id, "access_level": level or "write",
                "encrypted_dek": create_envelope(
                    raw, self._keypair.to_nacl_private_key().encode(), bytes(self._keypair.encryption_pk)).hex(),
            })
        if added:
            self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, carried + added)

    def carry_keys_of_removed(self, removed: set[str]) -> None:
        """``carry_held_keys`` for this account's envelopes from ``removed``,
        before a log that removes them is stored."""
        if not removed:
            return
        marks = ",".join("?" * len(removed))
        self.carry_held_keys([dict(row) for row in self._db.fetchall(
            "SELECT dek_id, user_id, created_by, access_level FROM access_envelopes "
            f"WHERE user_id = ? AND created_by IN ({marks})", (self._user_id, *sorted(removed)))])

    def _current_here(self, dek_id: str) -> bool:
        """The log here still names ``dek_id`` its folder's current key.

        R18 #518 (second_admin default run): the admin's re-key withdrew the
        envelope on the server, then the server lost its team log and took
        back a copy without that re-key. The tombstone came without the
        record that retires the key: applied, this account's other device
        held a current key it could open nowhere (items unreadable, a grant
        and its own re-key failing on a crypto error) until the admin's
        device put the record back. It goes once the log here retires it."""
        from .. import teamlog

        team = local_team_state(self._db)
        if team is None or dek_id not in team.dek_index:
            return False
        folder, _gen = team.dek_index[dek_id]
        return teamlog.current_key(team, folder) == dek_id

    def _own_envelope_dek(self, envelope_id: str) -> Optional[str]:
        """The key of this account's envelope held here or withdrawn here
        only by this device's own pending re-key batch."""
        row = self._db.fetchone(
            "SELECT dek_id FROM access_envelopes WHERE id = ? AND user_id = ?", (envelope_id, self._user_id)
        )
        if row is not None:
            return row["dek_id"]
        return next((
            item["dek_id"] for item in pending_states.rekey_batch(self._db).get("envelope_tombstones") or []
            if item["id"] == envelope_id and item.get("user_id") == self._user_id
        ), None)

    def _release_held_own_envelopes(self) -> None:
        carried = self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
        if carried:
            from .. import teamlog

            keys = self._own_item_keys(held=True)  # carry_held_keys: the trash too
            # A key held back from the rotation batch (rotation_holds_back_stale)
            # stays while it is its folder's current one: the queued re-key
            # opens it to seal what is under it again.
            team = local_team_state(self._db)
            current = {teamlog.current_key(team, folder) for folder in team.folders} if team else set()
            keep_carried = [item for item in carried if item["dek_id"] in keys or item["dek_id"] in current]
            if keep_carried != carried:
                self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, keep_carried)
        # Envelopes held by a version before plan WP3 (hold_own_envelope,
        # gone: key_store keeps such a key) go as before.
        held = self._db.get_meta_json(HELD_OWN_ENVELOPES_META) or []
        if not held or self._dek_mgr is None:
            return
        keep = []
        with self._db.transaction():
            for envelope_id in held:
                dek_id = self._own_envelope_dek(envelope_id)
                if dek_id is None:
                    continue
                if self._own_items_sealed_with(dek_id) or self._current_here(dek_id):
                    try:
                        self._dek_mgr.unlock_dek(dek_id)
                        keep.append(envelope_id)
                        continue
                    except (CryptoError, RuntimeError, KeyError, ValueError):
                        pass  # nothing here can seal them again: the tombstone stands
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
                self._db.execute(
                    "INSERT OR IGNORE INTO withdrawn_envelopes (envelope_id) VALUES (?)", (envelope_id,)
                )
            self._db.set_meta_json(HELD_OWN_ENVELOPES_META, keep)

    def _folder_key_now(self, env, by_time: bool = True, grant_waits: bool = False) -> tuple[Optional[str], bool]:
        """The key that replaced the one of this account's envelope ``env``, and
        whether the member gets nothing for it (``current_folder_key``); (None,
        False) when the key was not replaced, or the new one is not here yet.

        R13 i22 (TeamLogMachine, seed 190001): the server lost its database
        with the folder's newest key, and another desktop that never held that
        key made the next one from the key before it (lost_log_key), so no
        archive says what replaced the lost key. Its envelopes waited here
        for good ('envelope references unknown DEK'), an unsent identity
        rotation that carries one was refused whole on every push, and a grant
        still waiting for its access.set never arrived. The log says it. No
        server takes an envelope of a key the log replaced, and nothing the
        server has is sealed with this one, so there it gives nobody anything;
        a reader the log names who lacks the new key gets it by
        _seal_again_what_the_log_keys_do_not_open. ``grant_waits``: a grant the
        log does not have yet goes onto the new key, unless a later re-key is
        tagged as that member's removal."""
        from ulid import ULID

        from .. import teamlog
        from .dek import archive_removed
        from .reseal_plan import held_now

        found, withdrawn = current_folder_key(
            self._db, self._dek_mgr, env["dek_id"], env["user_id"], ULID.from_str(env["id"]).milliseconds, by_time)
        team = self.team_state()
        if found is not None or team is None or env["dek_id"] not in team.dek_index:
            return found, withdrawn
        folder, gen = team.dek_index[env["dek_id"]]
        keys, current = [key for key, _author in team.folders[folder]], teamlog.current_key(team, folder)
        if current == env["dek_id"] or not held_now(self._dek_mgr, [current]) or not self._db.fetchone(
                "SELECT 1 FROM deks WHERE id = ? AND node_id = ?", (current, folder)):
            return None, False
        return current, not grant_waits or any(
            archive_removed(archive, new, self._dek_mgr.unlock_dek(new), env["user_id"])
            for old in keys for new, archive in self._dek_mgr._successor_links(old) if new in keys[gen + 1:])

    def _rotation_envelopes_on_successors(self) -> None:
        """R16-Z SM20 (deep stateful run): an unsent identity rotation re-sealed
        a grant under a folder key another device's re-key has since replaced
        (pulled after the rotation was built). The server takes no live
        envelope under a key that names no folder any more ('envelope
        references unknown DEK') and refused the whole rotation on every push.
        As for a grant outside the rotation (SM19c, _grant_again_on_successors):
        the retired copy leaves the unit; a member the re-key neither withdrew
        nor gave the current key gets it on that key, in the unit."""
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or self._dek_mgr is None or self._keypair is None:
            return
        from ..crypto.envelope_crypto import create_envelope

        tombstoned = {item["id"] for item in pending.get("envelope_tombstones") or []}
        resealed = [i for i in pending.get("object_ids") or [] if i not in tombstoned]
        if not resealed:
            return
        rows = self._db.fetchall(
            "SELECT e.id, e.dek_id, e.user_id, e.access_level FROM access_envelopes e "
            "JOIN deks d ON d.id = e.dek_id WHERE d.scope = 'folder' AND d.node_id IS NULL "
            f"AND e.id IN ({','.join('?' * len(resealed))})",
            tuple(resealed),
        )
        object_ids = list(pending["object_ids"])
        withheld = queued_for_removal(self._db)
        own_sk = self._keypair.to_nacl_private_key().encode()
        changed = False
        with self._db.transaction():
            for env in rows:
                current, withdrawn = self._folder_key_now(env)
                if current is None:
                    continue
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (env["id"],))
                object_ids.remove(env["id"])
                self._push_cache.pop(env["id"], None)
                changed = True
                key_row = self._db.fetchone(
                    "SELECT encryption_pk FROM known_keys WHERE user_id = ?", (env["user_id"],)
                )
                if withdrawn or key_row is None or env["user_id"] in withheld or self._db.fetchone(
                    "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                    (current, env["user_id"]),
                ):
                    continue
                new_id = new_ulid()
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_id, current, env["user_id"], self._user_id, env["access_level"],
                     create_envelope(self._dek_mgr.unlock_dek(current), own_sk, bytes(key_row["encryption_pk"]))),
                )
                object_ids.append(new_id)
                # Envelopes are pushed with their folder.
                outbox.queue_writes(self._db, "nodes", "id = (SELECT node_id FROM deks WHERE id = ?)", (current,))
            if changed:
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": object_ids})

    def _rotation_seals_pulled_foreign_keys(self) -> None:
        """R15 #441 for a key pulled after the unsent identity rotation was built.

        Review 10 follow-up (scripted pending_rotation_meets_a_logged_member_remove,
        second admin): the second admin re-keyed a folder during a handover
        and handed the role back while B's rotation waited. The new key came
        only as the second admin's envelope, sealed to the account's old key;
        the rotation, built before, sealed only the keys held then. Once it
        landed no device of the account opened the folder, and nobody else
        may reissue an admin's key. The admin seals it to itself in the batch.
        """
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or self._dek_mgr is None or self._keypair is None:
            return
        from .. import teamlog
        from ..crypto.envelope_crypto import create_envelope

        team = local_team_state(self._db)
        if team is None or not teamlog.is_admin(team, self._user_id):
            return
        foreign = set(self._db.get_meta_json("foreign_dek_ids") or [])
        object_ids = list(pending.get("object_ids") or [])
        in_batch = set(object_ids)
        own_sk = self._keypair.to_nacl_private_key().encode()
        own_pk = bytes(self._keypair.encryption_pk)
        added = []
        with self._db.transaction():
            for folder in sorted(team.folders):
                dek_id = teamlog.current_key(team, folder)
                if dek_id not in foreign or not teamlog.may_seal(team, folder) or any(
                    row["id"] in in_batch for row in self._db.fetchall(
                        "SELECT id FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
                        (dek_id, self._user_id),
                    )
                ) or not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):
                    continue
                try:
                    dek = self._dek_mgr.unlock_dek(dek_id)
                except (CryptoError, RuntimeError, KeyError, ValueError):
                    continue  # not held here: nothing to seal
                new_id = new_ulid()
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_id, dek_id, self._user_id, self._user_id,
                     team.access.get(folder, {}).get(self._user_id, "write"),
                     create_envelope(dek, own_sk, own_pk)),
                )
                added.append(new_id)
                outbox.queue_write(self._db, folder)
            if added:
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": object_ids + added})

    def _team_state_with_queue(self):
        """The log as the rotation's request leaves it: queued team changes
        the session could not send first (a server that lost the rotation
        signs the account in for it alone) go in the same request, before
        member.keys (R13 finding 1114, rec_f0: a queued access change made a
        folder wait for a re-key the rotation's reissue was then refused for)."""
        team = self.team_state()
        pending = self.pending_team_changes()
        if team is None or not pending or not pending_states.key_change_journal(self._db).get("identity"):
            return team
        from .. import teamlog

        try:
            return teamlog.replay(self.team_log_records(pending), team)
        except teamlog.TeamLogError:
            return team  # the send refuses it the same way; nothing more held back

    def rotation_holds_back_stale(self, team) -> None:
        """Keep this account's own reissue for a folder waiting for a re-key here.

        Seed test_a_full_resync_does_not_reseal_a_member_queued_for_removal:
        A's unsent identity rotation sealed the folder's key (the second
        admin's re-key, held by its envelope) to A's new identity; then A
        revoked the second admin, whose re-key waits for the rotation to land.
        The server takes no new envelope for a folder waiting for a re-key
        ('folder waits for a re-key'), so every push of the rotation was
        refused for good. This account's envelope stays here
        (OWN_LOCAL_ENVELOPES_META, never sent): once the rotation lands it
        opens the key for that re-key, and it goes as the takeover's do.
        Another member's reissue there is dropped: that re-key seals the new
        key to the log's recipients."""
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or team is None:
            return
        from .. import teamlog

        object_ids = list(pending.get("object_ids") or [])
        kept: dict[str, dict] = {}
        with self._db.transaction():
            for row in self._db.fetchall(
                "SELECT * FROM access_envelopes WHERE created_by = ?", (self._user_id,)
            ):
                found = team.dek_index.get(row["dek_id"])
                if row["id"] not in object_ids or found is None or teamlog.may_seal(team, found[0]):
                    continue
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (row["id"],))
                object_ids.remove(row["id"])
                self._push_cache.pop(row["id"], None)
                if row["user_id"] == self._user_id:
                    kept[row["dek_id"]] = {
                        "id": row["id"], "dek_id": row["dek_id"], "user_id": row["user_id"],
                        "created_by": row["created_by"], "access_level": row["access_level"],
                        "encrypted_dek": bytes(row["encrypted_dek"]).hex(),
                    }
            if object_ids != list(pending.get("object_ids") or []):
                if kept:
                    self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, [
                        item for item in self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
                        if item["dek_id"] not in kept
                    ] + list(kept.values()))
                pending_states.set_rekey_batch(self._db, {**pending, "object_ids": object_ids})

    def _rotation_keeps_out_unlogged_keys(self, team) -> None:
        """An envelope on a key the team log does not know stays out of the rotation.

        Deep run d9 (sa93, SecondAdminMachine on 959a2a1): the server lost its
        team log and device B of the admin put its shorter copy back. A's
        re-key, which only the lost records named, was still on the server:
        its key (naming the team folder) and the member's envelope on it. B
        pulled both, rotated the identity and sealed that envelope again; the
        server takes no envelope on a key its log does not know ('envelope for
        a key the team log does not know'; for a folder the put-back log does
        not know either, 'another account gets a key only with an access.set')
        and refused the whole rotation on every push.

        The log names nobody to hold such a key, so the rotation has nothing
        to reissue: the re-sealed copy leaves the unit and the envelope stays
        as the server holds it, as a pulled one waits until the log names its
        key (sync_apply, UNKNOWN_KEY_ENVELOPES_META). Once the log names the
        key (the device holding the lost records makes them again), the
        envelope is this account's word that the member got it, and it is
        sealed again under the identity the log names then
        (_seal_again_what_the_log_keys_do_not_open); withdrawn here, the
        member lost the folder. ``team``: the log as the rotation's request
        leaves it (_team_state_with_queue); a grant waiting with its records
        is not in the unit (_push_team_grants).
        """
        pending = pending_states.rekey_batch(self._db)
        if not pending.get("identity_rotation") or team is None:
            return
        tombstones = list(pending.get("envelope_tombstones") or [])
        object_ids = list(pending.get("object_ids") or [])
        resealed = sorted(set(object_ids) - {item["id"] for item in tombstones})
        if not resealed:
            return
        rows = self._db.fetchall(
            "SELECT e.id, e.dek_id, e.user_id, d.node_id FROM access_envelopes e "
            "LEFT JOIN deks d ON d.id = e.dek_id WHERE e.created_by = ? "
            f"AND e.id IN ({','.join('?' * len(resealed))})",
            (self._user_id, *resealed),
        )
        # The server's rule (server/app/team_log.py envelope_refusal): a key
        # outside the log gets no new envelope for another account, and none
        # at all while it names a folder of the log.
        unlogged = [
            row for row in rows if row["dek_id"] not in team.dek_index
            and (row["user_id"] != self._user_id or row["node_id"] in team.folders)
        ]
        if not unlogged:
            return
        with self._db.transaction():
            for row in unlogged:
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (row["id"],))
                object_ids.remove(row["id"])
                self._push_cache.pop(row["id"], None)
                for item in [t for t in tombstones
                             if (t["dek_id"], t["user_id"]) == (row["dek_id"], row["user_id"])]:
                    outbox.restore_envelope(self._db, item, self._user_id)
                    tombstones.remove(item)
                    object_ids.remove(item["id"])
                    self._push_cache.pop(item["id"], None)
            pending_states.set_rekey_batch(
                self._db, {**pending, "object_ids": object_ids, "envelope_tombstones": tombstones})

    def _seal_again_what_the_log_keys_do_not_open(self) -> None:
        """This account's envelope on a folder's current key opens with the
        keys the team log names, or an admin device seals the key again.

        A recipient opens an envelope with the sender's key in the log. An
        identity rotation reissues what the log names then. An envelope sealed
        under the identity before it still became the log's word afterwards
        in two ways, and the member read nothing of the folder ('No authorized
        team envelope opens this key') until a re-key:

        - sa93: held back from the rotation on a key the server's log had
          lost (_rotation_keeps_out_unlogged_keys); the device holding the
          lost records then made them again;
        - a grant sealed here while another device of the account rotated
          the identity, sent after this device took the rotation over.

        R13 lost grant D: nor is one there at all, at the level the log names,
        when the server lost its whole database: a device made the lost
        access.set again, or put the log back, and the envelope sent with the
        grant was gone. The member was locked out for good. Whoever made the
        record again (the phone seals no key), an admin device that holds the
        key seals it, as it does to a rotated member. Not to one a removal was
        ever made for (_removed_before): after such a loss a readmission made
        again can lie past a newer removal, so only the admin gives them the
        key ('sezam grant-access').

        Only to the log's recipient of the folder (key_recipients), on its current key,
        while the log lets the folder be sealed, by the log's admin under the
        identity the log names. The server judges the new envelope as any
        (envelope_refusal). The former copy stays, as after a member's own
        rotation (_seal_to_rotated_members); the next rotation withdraws it.
        """
        from .. import teamlog
        from ..crypto.envelope_crypto import create_envelope, open_envelope

        if self._dek_mgr is None or self._keypair is None:
            return
        state = self.team_state()
        if state is None or not teamlog.is_admin(state, self._user_id):
            return
        own_pk = bytes(self._keypair.encryption_pk).hex()
        if state.members[self._user_id].encryption_pk != own_pk:
            return  # an identity the log does not name yet seals nothing its readers open
        # Not a key whose folder the server lost with its database: no row here
        # takes its envelope, though the key store still opens it (D3).
        here = {row["id"] for row in self._db.fetchall("SELECT id FROM deks")}
        folders = {key: folder for folder in state.folders if (key := teamlog.current_key(state, folder)) in here}
        ids = [row["id"] for row in self._db.fetchall(
            "SELECT id, dek_id FROM access_envelopes WHERE created_by = ? AND user_id != ? ORDER BY id",
            (self._user_id, self._user_id),
        ) if row["dek_id"] in folders]
        held = {(row["dek_id"], row["user_id"], row["access_level"]) for row in self._db.fetchall(
            "SELECT dek_id, user_id, access_level FROM access_envelopes")}
        lacking = sorted(
            (dek_id, user_id) for dek_id, folder in folders.items()
            for user_id, _pk, level in teamlog.key_recipients(state, folder)
            if user_id != self._user_id and (dek_id, user_id, level) not in held
        )
        if not ids and not lacking:
            return
        seen = hashlib.sha256(json.dumps([state.head_hash, own_pk, ids, lacking]).encode()).hexdigest()
        if self._db.get_meta(OWN_ENVELOPES_CHECKED_META) == seen:
            return
        if (
            pending_states.blocker(self._db, pending_states.GRANT_AGAIN)
            or pending_states.key_change_pending(self._db)
            or not self.team_log_trusted(state)
        ):
            return  # a pending re-key or rotation seals to the log's recipients itself
        projected = projected_team_state(self._db, self._user_id)
        withheld = queued_for_removal(self._db)
        own_sk = self._keypair.to_nacl_private_key().encode()

        def opens(blob: bytes, recipient_pk: bytes) -> bool:
            try:
                open_envelope(blob, own_sk, recipient_pk)[:] = bytes(32)
            except CryptoError:
                return False
            return True

        issued: dict[tuple[str, str], list[bytes]] = {}
        for row in self._db.fetchall(
            "SELECT dek_id, user_id, encrypted_dek FROM access_envelopes "
            "WHERE created_by = ? AND user_id != ? ORDER BY id",
            (self._user_id, self._user_id),
        ):
            if row["dek_id"] in folders:
                issued.setdefault((row["dek_id"], row["user_id"]), []).append(bytes(row["encrypted_dek"]))
        # Nor under a key the re-key replaced whose lost records the next push
        # puts back: it sealed the new one to them (R13 d15-sa).
        moves = puts_back(self, state, {folders[dek_id] for dek_id, _ in lacking})
        for pair in lacking:
            if folders[pair[0]] not in moves:
                issued[pair] = []
        readers = {folder: {r[0]: r for r in teamlog.key_recipients(state, folder)}
                   for folder in {folders[dek_id] for dek_id, _ in issued}}
        waits = False  # asked again on the next pull, whatever it brings
        with self._db.transaction():
            for (dek_id, user_id), blobs in sorted(issued.items()):
                folder = folders[dek_id]
                recipient = readers[folder].get(user_id)
                if recipient is None or not teamlog.may_seal(state, folder):
                    continue  # no reader by the log, or its re-key seals to the readers
                recipient_pk = bytes.fromhex(recipient[1])
                if any(opens(blob, recipient_pk) for blob in blobs):
                    continue
                # docs/SYNC_SINGLE_SOURCE.md 3.5, as the core's rotated seals: no
                # envelope under a key a removal queued here retires.
                if user_id in withheld or (projected is not None and not teamlog.may_seal(projected, folder)):
                    waits = True
                    continue
                try:
                    dek = self._dek_mgr.unlock_dek(dek_id)
                except (CryptoError, RuntimeError, KeyError, ValueError):
                    waits = True  # not held here yet; a device holding it seals it too
                    continue
                if self._removed_before(state, folder, user_id) if (dek_id, user_id) in lacking \
                        else self._is_back_unasked(state, dek_id, user_id):
                    logger.warning(
                        "%s has access to a folder by the team log and no key of it%s: "
                        "if they are to read it, run 'sezam grant-access %s %s%s'",
                        user_id, WAS_REMOVED if _removal_shown(self, state, folder, user_id) else MAY_BE_REMOVED,
                        user_id, folder, " --write" if recipient[2] == "write" else "")
                    continue
                self._db.execute(
                    "INSERT INTO access_envelopes "
                    "(id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (new_ulid(), dek_id, user_id, self._user_id, recipient[2],
                     create_envelope(dek, own_sk, recipient_pk)),
                )
                outbox.queue_write(self._db, folder)
            if not waits:
                self._db.set_meta(OWN_ENVELOPES_CHECKED_META, seen)

    def _is_back_unasked(self, state, dek_id: str, user_id: str) -> bool:
        """I7: whether only a log that lost their removal lets ``user_id`` have
        ``dek_id`` (rule P, lost_rekey_record.removed_and_back). Such a member
        who rotated their identity gets no key by itself: rule P would take
        that envelope for the admin's word that they are back."""
        return (dek_id, user_id) in removed_and_back(self, state, [dek_id])

    def _removed_before(self, state, folder: str, user_id: str) -> bool:
        """Whether a removal of ``user_id`` was ever made, as far as this
        device can tell: the log records one, or a re-key of one of
        ``folder``'s keys, or of a key that replaced one, carries their tag
        (dek.removal_archive_id), also one the log does not name: the server
        may have lost that record, or not taken it. A re-key the log names
        whose archive is not here may be one; not one whose key the server
        lost, so that the next was made from a key before it (lost_log_key):
        its archive never comes, and it held back everybody's key for good."""
        if _removal_shown(self, state, folder, user_id):
            return True
        keys = [key for key, _author in state.folders[folder]]
        shown = {0}
        for at, old in enumerate(keys):
            for new, _archive in self._dek_mgr._successor_links(old):
                if new in keys:
                    shown |= set(range(at + 1, keys.index(new) + 1))
        return len(shown) < len(keys)
