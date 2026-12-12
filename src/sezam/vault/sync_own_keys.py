"""This account's own keys across re-keys, removals and identity rotations.

Part of SyncClient (sync_client.py), split out of sync_rekey.py without a
change of behaviour (review d615826 R6-H: no sync module past its limit).
"""

from __future__ import annotations

from typing import Optional

from nacl.exceptions import CryptoError

from ..crypto.aead import parse_envelope
from ..models import bytes_to_ulid, new_ulid
from . import outbox, pending_states
from .rekey_abandon import HELD_OWN_ENVELOPES_META, OWN_LOCAL_ENVELOPES_META
from .sync_common import current_folder_key, queued_for_removal
from .sync_rekey import _MINE
from .team_log_local import local_team_state
from .team_log_state import log_read_once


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

    def hold_own_envelope(self, envelope_id: str) -> bool:
        """Keep this account's envelope a pulled tombstone withdraws while own
        items here are still sealed with its key (True: kept).

        Stateful seed (second admin, review 10): a former admin's re-key gave
        this account the folder's key only by envelope; the admin's next
        re-key withdrew it on the server. Applied at once, the tombstone took
        the key from a device whose own unsent entry was still sealed with it,
        and that entry could never be sealed again on the new key (lost).
        Test unpulled_device_re_keys_what_another_re_keyed: the same for B's
        unsent delete of the folder, whose trashed copy no longer opened. The
        envelope opens only as the log allows (may_open_superseded) and goes
        once those items are sealed again or can no longer be.

        Stateful seed (second admin, p503_sa3): this device's own handover
        re-key had withdrawn the envelope here (still this account's authority
        until the batch lands, as the key manager reads it) when another
        device's rival re-key withdrew it on the server. Not held, the dropped
        batch had no envelope to put back, and the trashed entries it had left
        on the old key never opened again."""
        dek_id = self._own_envelope_dek(envelope_id)
        if dek_id is None or not (self._own_items_sealed_with(dek_id) or self._current_here(dek_id)):
            return False
        held = self._db.get_meta_json(HELD_OWN_ENVELOPES_META) or []
        if envelope_id not in held:
            self._db.set_meta_json(HELD_OWN_ENVELOPES_META, held + [envelope_id])
        return True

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
        from ulid import ULID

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
                current, withdrawn = current_folder_key(
                    self._db, self._dek_mgr, env["dek_id"], env["user_id"], ULID.from_str(env["id"]).milliseconds
                )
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
