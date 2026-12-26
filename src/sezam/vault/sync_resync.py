"""Full resync: the server's state replaces the local one (RC1 rule b).

Part of SyncClient (sync_client.py); split out without a change of behaviour.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from . import (
    drop_refused, key_resend, key_store, log_put_back, lost_grant_keys, oplock, outbox, pending_states, resync_went_back,
    saved_copy, sync_reask,
)
from .sync_pull import cursor_after
from .personal_root import drop_unsent_root, is_personal_root, served_root_to_adopt
from .schema import row_payload_hash
from .team_log_state import _set_queued_changes, queued_changes

from .sync_common import (
    logger,
    FULL_RESYNC_HINT,
    REJOINED_META,
    RESEED_ARCHIVES_META,
    SERVER_ROLLBACK_META,
)
from .sync_writers import LOG_REFUSED_ENVELOPES_META, UNKNOWN_KEY_ENVELOPES_META


class ResyncMixin:
    """SyncClient methods: full resync: the server's state replaces the local one."""

    def full_resync_blocker(self) -> Optional[str]:
        """Why a full resync would destroy local key material, or None.

        A full resync overwrites every local DEK wrap with the server's. While
        this device holds an unpushed password change or member re-key, the
        server's wraps are under the old KEK / old DEKs: every DEK would end up
        unreadable here and the pending push would have nothing left to send.
        """
        # Stateful test SM40: a password change whose journal keeps the old KEK
        # survives it - every server wrap is re-wrapped into the change as it
        # is applied (SM31). Refused, a change that had to pull a DEK made
        # elsewhere past the server's GC floor (410) could never go out.
        # SM54: the same with an identity rotation; the journal keeps the old
        # keypair, and re-sealed envelopes wait in the outbox's rekey row.
        found = pending_states.blocker(self._db, pending_states.FULL_RESYNC)
        return found.message if found else None

    def _after_history_changed(self, exc: Exception, anchor_seq: int) -> dict:
        """A push the server refused with 409 history_changed (from sync_push)."""
        # Stateful test SM7: the server lost a commit this device saw
        # (its own push included). Nothing was applied.
        # Review 12 of d70aba5: this one unsigned answer set the flag,
        # which spares the pull's gate its second question. The pull
        # decides now (R11-P0-4): only a server that went back sets it.
        try:
            pulled = self.pull()
        except RuntimeError as e:
            if self._db.get_meta(SERVER_ROLLBACK_META) is None:
                raise
            pulled = {"rollback_warning": str(e)}
        if self._db.get_meta(SERVER_ROLLBACK_META) is None:
            raise RuntimeError(
                "The server refused the push as built on a commit it no longer "
                "holds, but its pull still shows that commit; nothing was sent. "
                "Sync again."
            ) from exc
        message = pulled.get("rollback_warning") or (
            f"Sync rollback detected: the server no longer holds commit_seq "
            f"{anchor_seq} as this device saw it (restored from a backup). "
            f"{FULL_RESYNC_HINT}"
        )
        return {"accepted": [], "conflicts": [], "rollback_warning": message}

    def _writes_to_reseal_on_retired_keys(
        self, objects: list[dict], refused: set[str],
    ) -> set[str]:
        """Refused server copies sealed with a team key the log has since
        replaced that this device seals again: its own write as it sent it,
        or, holding the folder's current key, a write by an account the log
        still lets write there.

        R16-N21 (stateful TeamLogMachine@37/@38): the write landed before
        another device's re-key of its folder, which did not hold it. Every
        client refuses such a copy ('sealed with an old key generation'), so
        the snapshot dropped it here too and nobody ever sealed it again: lost
        to the team and open to the removed member. Taken as it is, the re-seal
        after the pull sends it one version up under the current key (SM28).

        Capability run 134 under S6 (every organisation has a log): the writer
        can lose its record of the write (a web tab signed in again, a device
        never used again); the folder's owner then refused the copy too and
        could not finish the re-key for it. A removed member's copy stays
        refused: the log no longer lets them write.

        R13 restore-2: where the folder's current key is neither here nor in
        the batch the log's admin takes them too: the server may have lost
        that key, and the re-key over it (lost_log_key) seals what is here
        again.
        """
        from .. import teamlog
        from .misplaced import folder_served_in
        from .sync_writers import IGNORED_WRITES_META, REFUSED_COPIES_META, _sealing_dek_id

        team = self.team_state()
        if team is None or not refused:
            return set()
        sent = {
            row["object_id"]: (row["version"], row["payload_hash"])
            for row in self._db.fetchall("SELECT object_id, version, payload_hash FROM object_sent_version")
        }
        # Plan WP3: what this device opens now (key_store included), not the
        # mirror's rows a full resync prunes.
        from .reseal_plan import held_now

        wanted = set()
        for obj in objects:
            key = _sealing_dek_id(obj) if obj["id"] in refused else None
            if key in team.dek_index:
                wanted |= {key, teamlog.current_key(team, team.dek_index[key][0])} - {None}
        held = held_now(self._dek_mgr, wanted) if self._dek_mgr is not None else {
            row["id"] for row in self._db.fetchall("SELECT id FROM deks")}
        # What the same batch brings (all of them, for a new device).
        here = held | {o["id"] for o in objects if o.get("object_type") == "dek" and not o.get("is_deleted")}
        taken = set()
        for obj in objects:
            if (
                obj["id"] not in refused or obj.get("object_type") not in ("node", "entry")
                or obj.get("is_deleted")
            ):
                continue
            dek_id = _sealing_dek_id(obj)
            found = team.dek_index.get(dek_id) if dek_id else None
            signer = self._signer_id(obj)
            if found is None or teamlog.key_generation(team, found[0], dek_id)[0] == "current":
                continue
            own = signer == self._user_id and sent.get(obj["id"]) == (
                int(obj.get("version") or 0), obj.get("payload_hash")
            )
            current = teamlog.current_key(team, found[0])
            lost = current not in here and teamlog.is_admin(team, self._user_id)
            finished_here = (
                signer is not None and (dek_id in held and current in held or lost and dek_id in here)
                and teamlog.may_write(team, found[0], signer)
                # In another team folder nobody can seal it: bring_home.py has it.
                and folder_served_in(self._db, team, objects, obj) in (None, found[0])
            )
            if own or finished_here:
                taken.add(obj["id"])
        if taken:
            for key in (IGNORED_WRITES_META, REFUSED_COPIES_META):
                kept = dict(self._db.get_meta_json(key) or {})
                self._db.set_meta_json(key, {k: v for k, v in kept.items() if k not in taken})
            taken |= self._judged_again_below(objects, refused, taken)
        return taken

    def _judged_again_below(self, objects: list[dict], refused: set[str], taken: set[str]) -> set[str]:
        """The copies of the batch refused only for being below a folder
        taken above (and below those), judged now on their own, as the next
        pull judges a write held below a folder no longer refused
        (_with_held_back_writes): the ids that pass.

        R13 d14-sa (deep run on 8ae294a): a reseed by a device that missed a
        re-key sent a subfolder's copy sealed with its parent's retired key,
        and an item in it another device of the account had changed. The
        full resync took the subfolder to seal it again, but the item stayed
        refused as 'below a refused folder': this device's own older copy of
        it was kept and queued on the server's newer one. Either its push
        superseded the other device's change with the older copy, or (once
        the next pull let the server's copy in) it was a version conflict on
        every push, 'sezam push' named as the way out and never sending it.
        """
        from .sync_writers import BELOW_REFUSED_WRITES_META, IGNORED_WRITES_META

        below = self._db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}
        ignored = self._db.get_meta_json(IGNORED_WRITES_META) or {}
        by_id = {obj["id"]: obj for obj in objects}
        waiting = {
            obj_id: by_id[obj_id] for obj_id in sorted(refused)
            if obj_id in below and obj_id in by_id and obj_id not in taken
        }
        judged, revived, progress = set(taken), [], True
        while progress:
            progress = False
            for obj_id, obj in list(waiting.items()):
                parent = obj.get("parent_ref")
                if parent in judged or parent not in ignored:
                    revived.append(obj)
                    judged.add(obj_id)
                    del waiting[obj_id]
                    progress = True
        if not revived:
            return set()
        # Review 1 (B2): every folder this pass applies, as the next pull
        # walks them once stored, not the local rows they replace.
        accepted = {
            obj["id"]: obj.get("parent_ref") for obj in objects
            if obj.get("object_type") == "node" and (obj["id"] not in refused or obj["id"] in taken)
        }
        again = self._unauthorized_writes(revived, accepted=accepted)
        return {obj["id"] for obj in revived} - again

    def _rebind_nodes_of_pruned_deks(self) -> None:
        """Bind a folder whose DEK the full resync dropped to one it kept.

        Review 7c10379 R7-G (state machine: the server restored from a backup
        taken before a member re-key): a folder another account owns keeps
        its local DEK binding when its server copy is applied, so on a
        member's desktop it stayed on the re-key's DEK the server lost. That
        DEK was pruned, the deferred foreign key failed the commit, and every
        'sezam pull --full-resync' there raised IntegrityError. The folder
        takes its own kept DEK (a re-key's replacement, else the newest), else
        its parent's.

        R19 (manual stateful-deep 46984167524 on 6b17502): a team folder's
        generations before the lost re-key are no longer bound to it (a re-key
        unbinds the key it replaces), so it took its parent's key, the admin's
        personal root key; the next pull of the folder's current key moved
        every node on that key, the personal root too. A team folder takes the
        newest generation the log names for it that this device holds.
        """
        team = self.team_state()
        for _ in range(64):  # one level of folders per round
            rows = self._db.fetchall(
                "SELECT id, parent_id FROM nodes WHERE dek_id NOT IN (SELECT id FROM deks)"
            )
            moved = False
            for row in rows:
                own = self._held_team_folder_key(team, row["id"]) or self._db.fetchone(
                    "SELECT id FROM deks WHERE node_id = ? AND scope != 'tier2' ORDER BY "
                    "id IN (SELECT replaced_by FROM dek_archive) DESC, id DESC LIMIT 1",
                    (row["id"],),
                )
                parent = None if own or not row["parent_id"] else self._db.fetchone(
                    "SELECT dek_id AS id FROM nodes WHERE id = ? AND dek_id IN (SELECT id FROM deks)",
                    (row["parent_id"],),
                )
                if own or parent:
                    self._db.execute(
                        "UPDATE nodes SET dek_id = ? WHERE id = ?", ((own or parent)["id"], row["id"])
                    )
                    moved = True
            if not moved:
                return

    def _held_team_folder_key(self, team, folder: str) -> Optional[dict]:
        from .. import teamlog

        if team is None or not teamlog.is_team_folder(team, folder):
            return None
        for dek_id, _author in reversed(team.folders.get(folder, [])):
            if self._db.fetchone("SELECT 1 FROM deks WHERE id = ? AND scope != 'tier2'", (dek_id,)):
                return {"id": dek_id}
        return None

    def _own_dek_wraps(self, with_key_change: bool = False) -> dict[str, tuple[bytes, int]]:
        """The DEK wraps this device's KEK opens, before a full resync resets them.

        Review 7c10379 H1: with every DEK at version 0 any server copy replaced
        the local wrap, and a server that kept the wraps from before a password
        change (old KEK, old version, validly signed back then) locked the
        vault for good. A pending key change re-wraps the server's copies
        itself and stops the resync when it cannot (SM40). with_key_change:
        the wraps even then, for keys the server holds no copy of
        (_own_keys_the_log_names).
        """
        if self._dek_mgr is None or (self.has_pending_key_change() and not with_key_change):
            return {}
        return {
            row["id"]: (bytes(row["encrypted_dek"]), row["version"])
            for row in self._db.fetchall("SELECT id, encrypted_dek, version FROM deks")
            if row["version"] > 0
            and self._dek_mgr.can_unwrap(row["id"], bytes(row["encrypted_dek"]), row["version"])
        }

    def _own_deks_still_in_use(
        self, own_wraps: dict[str, tuple[bytes, int]], kept_dek_ids: list[str]
    ) -> list[str]:
        """Own DEKs the snapshot left out while what it kept is sealed with them."""
        missing = [dek_id for dek_id in own_wraps if dek_id not in set(kept_dek_ids)]
        in_use = []
        for dek_id in missing:
            if self._db.fetchone(
                "SELECT 1 FROM nodes WHERE dek_id = ? UNION ALL "
                "SELECT 1 FROM entries WHERE dek_id = ? LIMIT 1",
                (dek_id, dek_id),
            ):
                in_use.append(dek_id)
        if in_use:
            logger.warning(
                "Full resync: the server left out %d key(s) still in use; kept", len(in_use)
            )
        return in_use

    def _own_keys_the_log_names(
        self, own_wraps: dict[str, tuple[bytes, int]], served_dek_ids: list[str], served_envelope_ids: list[str]
    ) -> tuple[list[str], list[str]]:
        """This account's own folder keys the team log names current that the
        snapshot left out, and the envelopes this account sent of them to
        members the log lets hold them.

        R12 seed 120506 (SecondAdminMachine @74): A's re-key after the role
        came back landed, then the server lost its data. B reseeded it without
        that key and A's log put the folder.key back (INV-7); A's full resync
        took nothing of the folder (the server had none) and pruned the key
        and its envelopes. No device held the folder's current key any more:
        the folder was gone on the server and A, and every re-key of it
        waited for good (rekey_waiting_for_log_key). The log is the
        authority, as for R16-N8: the key, A's confirmed copies sealed with
        it (kept_sent) and its sent envelopes stay and go back with the next
        push; an envelope for a member not rejoined yet waits for the rejoin
        (_envelopes_for_unknown_accounts)."""
        from .. import teamlog

        team = self.team_state()
        if team is None:
            return [], []
        served = set(served_dek_ids)
        named = []
        for folder in team.folders:
            dek_id = teamlog.current_key(team, folder)
            if dek_id in own_wraps and dek_id not in served and team.folders[folder][-1] == (dek_id, self._user_id):
                named.append(dek_id)
        if not named:
            return [], []
        served_envelopes = set(served_envelope_ids)
        envelopes = [
            row["id"] for row in self._db.fetchall(
                "SELECT id, dek_id, user_id FROM access_envelopes WHERE created_by = ?", (self._user_id,)
            )
            if row["dek_id"] in named and row["id"] not in served_envelopes
            and not outbox.is_pending(self._db, outbox.ENVELOPE, row["id"])
            and teamlog.may_hold_key(team, row["user_id"], row["dek_id"])
        ]
        logger.warning("Full resync: the server lost %d folder key(s) the team log names; kept", len(named))
        return named, envelopes

    def _drop_rekeys_the_server_lost(self, served_dek_ids: list[str]) -> None:
        """Take a re-key made again after a fork (follow_fork) out of the
        queued team changes when no server ever gets its new key.

        D4 (1), H1 (tests/test_r13_restore_requeued_rekey.py): the server was
        restored from before a removal and its re-key, another device changed
        the team, and this device queued both again. The resync takes the
        folder as served, on the key before; sent, the folder.key named a key
        nobody else could get: nobody could write in the folder, and only
        this device read it. The change behind the re-key (a removal, a
        lowered access) stays queued, or is in the log followed: it leaves
        the folder waiting for a re-key, which the next push makes from the
        served key and seals all this device kept with it. If the log
        followed asks for none (it never named the member there), follow_fork
        has noted who may hold that key, and the push makes one if they are
        not to read the folder (review 3 B1).

        The record stays when the server holds the key, or when the folder's
        own row was kept here on it (it goes out, with its key), and with it
        those of the folder before it: each names the key it replaces. An
        item only kept under a lost key does not keep it (review 1 B2). A
        folder's first key stays: it replaces none, and a grant queued with it
        needs it."""
        queue = queued_changes(self._db)
        kept, named = [], set()
        for kind, data in reversed(queue):
            if kind == "folder.key" and data["prev_dek_id"] is not None:
                if data["folder"] not in named and data["dek_id"] not in served_dek_ids and not self._db.fetchone(
                    "SELECT 1 FROM nodes WHERE id = ? AND dek_id = ?", (data["folder"], data["dek_id"])
                ):
                    continue
                named.add(data["folder"])
            kept.insert(0, [kind, data])
        if len(kept) != len(queue):
            logger.warning("Full resync: %d re-key(s) the server lost are made afresh", len(queue) - len(kept))
            _set_queued_changes(self._db, kept)

    def _own_unsent_envelopes_the_log_gives(self, kept_dek_ids: set[str], served_envelope_ids: list[str]) -> list[str]:
        """This account's envelopes not sent yet of a folder's current key
        that the team log lets their member hold.

        R12-TL1 (stateful-deep 47685226648, TeamLogMachine@76): the reseed's
        re-key of a folder the former admin held sealed the new key to that
        member, who had not rejoined yet; the envelope waited here for the
        rejoin. The server lost its data again first, another device
        reseeded it with the folder on that key, and this device's full
        resync pruned the envelope: no device held one, and the member lost
        the folder for good. It is not the server's state to win over: it
        never reached a server, and the log gives the member the key."""
        from .. import teamlog

        team = self.team_state()
        if team is None:
            return []
        served = set(served_envelope_ids)
        kept = []
        for row in self._db.fetchall(
            "SELECT id, dek_id, user_id FROM access_envelopes WHERE created_by = ? AND user_id != ?",
            (self._user_id, self._user_id),
        ):
            found = team.dek_index.get(row["dek_id"])
            if (
                row["id"] not in served and row["dek_id"] in kept_dek_ids and found is not None
                and outbox.is_pending(self._db, outbox.ENVELOPE, row["id"])
                and teamlog.current_key(team, found[0]) == row["dek_id"]
                and teamlog.may_hold_key(team, row["user_id"], row["dek_id"])
            ):
                kept.append(row["id"])
        return kept

    def _own_unsent_grants(
        self, kept_dek_ids: set[str], served_envelope_ids: list[str], live_folders: set[str]
    ) -> dict[str, list]:
        """This account's grants not sent yet (the envelope waits with its
        access.set), of a folder the server holds, for a member the log holds
        active: envelope id -> its queued log records.

        R12 seed 120504 (SA-c on fd932f1): B shared a folder while A's password
        change had made its key epoch stale; the grant was reported as going
        with the next push, the push needed the full resync, and the resync
        dropped the grant into its saved file - the member never got the
        folder. A grant is the admin's decision, not a copy to win over: it
        stays and goes with the next push (_grant_again_on_successors moves it
        onto the folder's current key)."""
        team = self.team_state()
        if team is None:
            return {}
        served = set(served_envelope_ids)
        kept: dict[str, list] = {}
        for row in self._db.fetchall(
            "SELECT id, dek_id, user_id FROM access_envelopes WHERE created_by = ? AND user_id != ?",
            (self._user_id, self._user_id),
        ):
            grant = outbox.body(self._db, outbox.TEAM_GRANT, row["id"])
            member = team.members.get(row["user_id"])
            if (
                grant and row["id"] not in served and row["dek_id"] in kept_dek_ids
                and outbox.is_pending(self._db, outbox.ENVELOPE, row["id"])
                and member is not None and member.active
                and all(data["folder"] in live_folders for kind, data in grant if kind == "access.set")
            ):
                kept[row["id"]] = grant
        return kept

    def _own_grants(self) -> dict[tuple[str, str], str]:
        """(folder, member) -> access level of this account's grants on each
        folder's current key, as this device holds them."""
        grants: dict[tuple[str, str], str] = {}
        for row in self._db.fetchall(
            "SELECT n.id AS folder, e.user_id, e.access_level FROM access_envelopes e "
            "JOIN nodes n ON n.dek_id = e.dek_id AND n.is_deleted = 0 "
            "WHERE e.created_by = ? AND e.user_id != ?",
            (self._user_id, self._user_id),
        ):
            key = (row["folder"], row["user_id"])
            if grants.get(key) != "write":
                grants[key] = row["access_level"]
        return grants

    def _grants_the_server_lost(self, before: dict[tuple[str, str], str]) -> list[dict]:
        """Review 13 (06c2adf) recommendation 6: after a server restore the
        full resync takes the server's state, and a grant this account sent
        after the backup is gone (rule (b)). Nothing said which; the admin had
        to find each member's folder again. A grant this device held whose
        folder is still here and whose member, still in the team and not queued
        for removal, has no envelope of the folder's current key is listed, for
        'sezam grant-access'. A folder below one listed for the same member is
        left out when it has no key of its own: the grant of the folder above
        covers it.

        Capability run 1106 (sa2, manual stateful-deep 48905873841): one with a
        key of its own was left out too, yet 'sezam grant-access' seals only
        the folder's own key. After a reseed by a device whose log lacked the
        grants, the member got the folder above again and lost the one below."""
        team = self.team_state()
        queued = set(pending_states.revocation_queue(self._db))
        lost: dict[tuple[str, str], str] = {}
        for (folder, user_id), level in sorted(before.items()):
            member = team.members.get(user_id) if team is not None else None
            if user_id in queued or (team is not None and (member is None or not member.active)):
                continue
            row = self._db.fetchone("SELECT dek_id FROM nodes WHERE id = ? AND is_deleted = 0", (folder,))
            if row is None or self._db.fetchone(
                "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (row["dek_id"], user_id)
            ):
                continue
            lost[(folder, user_id)] = level

        def covered(folder: str, user_id: str) -> bool:
            if self._db.fetchone(
                "SELECT 1 FROM nodes n JOIN deks d ON d.id = n.dek_id WHERE n.id = ? AND d.node_id = n.id",
                (folder,),
            ):
                return False  # a key of its own: its own grant
            seen = {folder}
            parent = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))
            while parent is not None and parent["parent_id"] and parent["parent_id"] not in seen:
                if (parent["parent_id"], user_id) in lost:
                    return True
                seen.add(parent["parent_id"])
                parent = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (parent["parent_id"],))
            return False

        found = [
            {"folder": folder, "user_id": user_id, "access_level": level}
            for (folder, user_id), level in sorted(lost.items()) if not covered(folder, user_id)
        ]
        if found:
            logger.warning("Full resync: the server lost %d grant(s) this account made", len(found))
        return found

    def _restore_own_dek_wraps(
        self, own_wraps: dict[str, tuple[bytes, int]], objects: list[dict]
    ) -> None:
        """Never lower a DEK version, never swap a wrap the KEK opens for one it does not."""
        server_versions = {
            obj["id"]: int(obj.get("version") or 0)
            for obj in objects
            if obj["object_type"] == "dek" and not obj.get("is_deleted")
        }
        pushed = self._db.get_meta_json("pushed_dek_versions") or {}
        foreign = set(self._db.get_meta_json("foreign_dek_ids") or [])
        # I15: a replaced key this account made as the admin for a while, which
        # the admin sent again as theirs, stays theirs (foreign). Kept as ours
        # it counted as sent, no push could carry it, and a password change
        # waited for it for good. It opens as any replaced key (key_store).
        from .. import teamlog

        team = self.team_state()
        taken_over = {
            obj["id"] for obj in objects
            if team is not None and obj["id"] in server_versions and obj["id"] in team.dek_index
            and self._signer_id(obj) != self._user_id
            and teamlog.key_generation(team, team.dek_index[obj["id"]][0], obj["id"])[0] == "old"
        }
        for dek_id, (wrap, version) in own_wraps.items():
            row = self._db.fetchone(
                "SELECT encrypted_dek, version FROM deks WHERE id = ?", (dek_id,)
            )
            if row is None or dek_id in taken_over:
                continue
            if row["version"] >= version and self._dek_mgr.can_unwrap(
                dek_id, bytes(row["encrypted_dek"]), row["version"]
            ):
                continue
            self._db.execute(
                "UPDATE deks SET encrypted_dek = ?, version = ? WHERE id = ?",
                (wrap, version, dek_id),
            )
            foreign.discard(dek_id)
            if server_versions.get(dek_id, 0) < version:
                pushed.pop(dek_id, None)  # the server gets this copy back
            else:
                logger.warning(
                    "Full resync: the server's wrap of DEK %s at version %d does not "
                    "open with this account's key; the local wrap stays",
                    dek_id, server_versions[dek_id],
                )
        self._db.set_meta_json("pushed_dek_versions", pushed)
        self._db.set_meta_json("foreign_dek_ids", sorted(foreign))

    def _unsent_work_on_held(self, held: dict) -> dict[str, list]:
        """Of the folders and items in ``held`` (what this full resync holds
        back; their rows stay as they are), those that carry unsent work:
        {id: [base_version, base_hash, version, payload_hash, base_parent]},
        the server copy the work was made on and the row as it is left.

        R13 ph5 (TeamLogMachine, local run): A deleted a folder (unsent); the
        server served the next version of an item in it under a retired key
        during A's full resync. The item's row stayed as it was, a tombstone
        one version up, and its queued write went with the others (rule (b)):
        an unsent change no longer queued, which read as the server's copy
        (a row without a queued write is one). The server's real copy, one
        version below, was refused as older from then on; A never showed the
        item again. Named, the row gives way to the server's copy
        (sync_apply._keeps_held_copy). Call before the queue is emptied."""
        with self._db.transaction(immediate=True):
            self._work_on_left_rows_takes_their_base()
        before = self._db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META) or {}
        left = {obj_id: before[obj_id] for obj_id in held if obj_id in before}
        for table, data in (("nodes", "NULL"), ("entries", "t.encrypted_data")):
            for row in self._db.fetchall(
                f"SELECT t.id, t.base_version, t.base_hash, t.base_parent, t.version, t.encrypted_meta, "
                f"{data} AS encrypted_data FROM {table} t WHERE {outbox.queued('t')}"
            ):
                if row["id"] in held:
                    left[row["id"]] = [
                        row["base_version"] or 0, (row["base_hash"] or "").lower(), row["version"],
                        row_payload_hash(row["encrypted_meta"], row["encrypted_data"]), row["base_parent"],
                    ]
        return left

    def _kept_below_a_refused_folder(self, kept_sent: dict, server_copies: dict) -> set[str]:
        """Of this device's own confirmed copies kept (R16-N8), those whose
        server copy, the same version or a newer one, was refused only for
        being below a refused folder: left as they are, the server's copy
        they build on, not queued on the server's. Once a pull lets the
        server's copy in it is judged and applied as any pulled copy; an edit
        made here meanwhile is a change of this copy, which the server's
        newer one turns into a conflict the pull names.

        R13 d14-sa review 1 (B1): queued with the server's copy as its base,
        the older copy either superseded the other device's change on the
        next push (R18-H3), or, once a pull let the server's copy in, was a
        conflict on every push that the pull took as explained: one change
        'sezam push' never sent. Review 2 (B1): named as a row a full resync
        left (RESYNC_LEFT_UNSENT_META, the server's copy its base), an edit
        made on it was sent as a change of the server's copy it never saw.
        A copy refused on its own still goes back, and so does a newer own
        copy over an older server one (a rollback).
        """
        from .sync_writers import BELOW_REFUSED_WRITES_META

        below = self._db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}
        return {
            obj_id for table in ("nodes", "entries") for obj_id, version in kept_sent[table].items()
            if obj_id in below and obj_id in server_copies
            and int(server_copies[obj_id].get("version") or 0) >= version
        }

    @oplock.held
    def full_resync(
        self,
        *,
        confirmed: bool = False,
        dirty_export_path: Optional[str | Path] = None,
    ) -> dict:
        """Replace the local sync snapshot with the server's.

        RC1 rule (b), operator 2026-12-03: the server's state wins. Nothing
        is merged back - neither what this device never sent nor what a server
        that lost its data no longer has. All of it is first saved to a file:
        an encrypted copy of the vault ('sezam restore PATH' opens it, with
        the current password). Bringing a server back after data loss is the
        manual procedure (docs/TECHNICKA_DOKUMENTACIA.md, SERVER_LOST_DATA_STEPS).
        """
        self._require_current_kek()
        blocker = log_put_back.full_resync_refusal(self)  # puts back the lost log first
        if blocker:
            raise RuntimeError(blocker)
        dirty_objects = self._collect_dirty_objects()
        if not confirmed:
            raise RuntimeError(
                "Full resync requires explicit confirmation; it replaces the local "
                f"snapshot with the server's ({len(dirty_objects)} unsynchronized object(s) "
                "are saved to a file, not sent)"
            )

        from .snapshots import take_snapshot, unsent_copy_path

        snapshot = take_snapshot(self._db, "full-resync")
        # Always: a restored server may have lost what this device did send.
        exported = Path(dirty_export_path) if dirty_export_path is not None else unsent_copy_path(self._db)
        self._db.backup(exported)
        logger.warning("Full resync: this device's copy saved to %s", exported)

        logger.warning("Starting explicitly confirmed full resync")
        self._tofu_checked_user_ids.clear()
        self._tofu_warnings = []
        self._replaced_at_rejoin = []  # what it replaces is in the copy saved above
        self._signing_key_rings.clear()
        self._reset_vouchers()
        if not self._token:
            self.authenticate()

        anchor = self._commit_anchor()
        # R13 d13-sae1: a copy from before a server that went back restores
        # in one step (saved_copy); judged as a pull judges the reply.
        resp, went_back_to = saved_copy.fetch_and_judge(self, anchor, self._fetch_pull_pages)
        server_lost_data = went_back_to is not None or self._db.get_meta(SERVER_ROLLBACK_META) is not None
        if went_back_to is not None:
            saved_copy.mark_from_before_rollback([exported, snapshot], went_back_to)

        objects = resp.get("objects")
        max_seq = resp.get("max_commit_seq")
        if (
            not isinstance(objects, list)
            or not isinstance(max_seq, int)
            or max_seq < 0
            or (objects and max_seq == 0)
        ):
            raise RuntimeError("Full resync returned an invalid snapshot")
        self._check_key_epoch(resp)
        # The team log is signed and only grows: a full resync never takes a
        # shorter or other one over (TeamLogMismatch).
        self._sync_team_log(resp.get("team_log_head"))
        self.require_trusted_team_log()

        allowed_types = {"node", "entry", "dek", "envelope", "dek_archive", "audit"}
        # #513 capability run 792: as in a pull, what a key the local log
        # retired signed waits; the rest comes in. Anything else that does not
        # verify refuses the resync.
        signed_by_a_retired_key = self._retired_key_judge()
        retired_held: dict[str, dict] = {}
        verified: list[dict] = []
        for obj in objects:
            if obj.get("object_type") not in allowed_types:
                raise RuntimeError(
                    f"Full resync contains unknown object type for {obj.get('id', '?')}"
                )
            if self._verify_object_signature(obj):
                verified.append(obj)
            elif signed_by_a_retired_key(obj, self._signer_id(obj)):
                retired_held[obj["id"]] = obj
            else:
                raise RuntimeError(
                    f"Full resync rejected object {obj.get('id', '?')}: {self._rejected(obj, 'invalid signature')}"
                )
        self._hold_audit_children(verified, retired_held)
        left_unsent = self._unsent_work_on_held(retired_held)
        ids_by_type = {
            object_type: [obj["id"] for obj in objects if obj["object_type"] == object_type]
            for object_type in allowed_types
        }
        objects = verified
        gc_floor = resp.get("gc_floor_seq")
        # SM57: an unsent identity rotation re-seals the server's envelopes below.
        rotation = pending_states.rekey_batch(self._db)
        if not rotation.get("identity_rotation"):
            rotation = {}
        key_resend.take_over_archived_keys(
            self._db, self._dek_mgr, set(ids_by_type["dek"]) | set(ids_by_type["dek_archive"]))
        # Review 7c10379 H1: a lockout guard, not a merge - a DEK wrap this
        # account's KEK opens is never swapped for a server copy it does not.
        own_wraps = self._own_dek_wraps()
        audit_versions = {
            row["id"]: row["version"] or 1
            for row in self._db.fetchall("SELECT id, version FROM deks WHERE scope = 'audit'")
        }
        # SM81: a team member's own root never goes up (idea #24); it is not
        # the server's to replace, so it stays the root, with its key.
        own_root = self._db.fetchone(
            "SELECT id, dek_id, version FROM nodes WHERE id = ? AND parent_id IS NULL AND is_deleted = 0",
            (self._db.get_meta("root_node_id") or "",),
        )
        if own_root is not None and own_root["id"] in ids_by_type["node"]:
            own_root = None
        # The vault's own root is its structure, not unsent work: queued as it
        # was, and sent again if the server held it once (TL7 personal root)
        # and lost it. One that never went up stays local (idea #24).
        own_root_sent = own_root is not None and self._db.fetchone(
            "SELECT 1 FROM object_server_seq WHERE object_id = ?", (own_root["id"],)
        ) is not None
        own_root_queued = [
            i for i in ((own_root["id"], own_root["dek_id"]) if own_root else ())
            if i and (own_root_sent or outbox.has_write(self._db, i))
        ]
        # web-p7 review 7 B2: a change below a copy the pulls refused goes
        # back to the copy held when it was queued (it is in the file now),
        # before this device's own copies are read (once the snapshot verified).
        put_back = drop_refused.put_back_for_resync(self)
        # This device's copies the server confirmed (sent, not unsent work).
        own_sent = {
            table: {
                row["id"]: row["version"] for row in self._db.fetchall(
                    f"SELECT t.id, t.version FROM {table} t JOIN object_sent_version s "
                    "ON s.object_id = t.id AND s.version = t.version"
                )
            }
            for table in ("nodes", "entries")
        }
        accepted = resync_went_back.accepted_copies(self._db)
        # R13 d14-sa review 2 (B3): and the folders a server confirmed.
        confirmed_folders = resync_went_back.confirmed_folders(self._db)
        # R13 i9: an item names no key of its own while it is on its folder's.
        # Read without that, the folder was kept and its items were dropped.
        held_on = {row["id"]: row["key"] for row in self._db.fetchall(
            "SELECT id, dek_id AS key FROM nodes UNION ALL SELECT e.id, COALESCE(e.dek_id, n.dek_id) "
            "FROM entries e JOIN nodes n ON n.id = e.node_id")}
        # R13 tl-a (finding 1116): B took the account keys over after the
        # restore, so a key change waited; own_wraps was empty and the folder
        # key B made at the hand-over, which the server lost and the log
        # names, was pruned. No device held it, and every re-key waited.
        # The server holds no copy of such a key: the local wrap is all.
        named_wraps = own_wraps or self._own_dek_wraps(with_key_change=True)
        log_named, log_named_envelopes = self._own_keys_the_log_names(
            named_wraps, ids_by_type["dek"], ids_by_type["envelope"])
        # I11: with the keys before them, and the archive each re-key left.
        earlier_keys, lost_archives = key_resend.own_chains_lost(
            self._db, self._dek_mgr, self._user_id, self.team_state(), named_wraps,
            set(ids_by_type["dek"]) | set(log_named), set(ids_by_type["dek_archive"]))
        log_named_envelopes += self._own_unsent_envelopes_the_log_gives(
            set(ids_by_type["dek"]) | set(log_named), ids_by_type["envelope"])
        unsent_grants = self._own_unsent_grants(
            set(ids_by_type["dek"]) | set(log_named), ids_by_type["envelope"],
            {obj["id"] for obj in objects if obj["object_type"] == "node" and not obj.get("is_deleted")})
        log_named_envelopes += [i for i in unsent_grants if i not in log_named_envelopes]
        grants_held = self._own_grants()

        self._db.begin()
        try:
            # The local schema has intentional node<->DEK references. Defer their
            # FK checks until the complete verified snapshot has been applied.
            self._db.execute("PRAGMA defer_foreign_keys = ON")
            # R1 (review C8): first in the transaction that prunes the mirror,
            # under the log just followed. Nothing before it here removes key
            # material this device may still open (the log follow withdraws
            # grants it made for others; a followed fork takes authority, not
            # material).
            key_store.keep_all_openable(self._db, self._dek_mgr)
            # Rule (b): what was not sent stays only in the saved copy.
            # A grant goes with its envelope (R15): both or neither.
            for kind in (outbox.WRITE, outbox.ENVELOPE, outbox.AUDIT, outbox.TEAM_GRANT):
                self._db.execute("DELETE FROM outbox WHERE kind = ?", (kind,))
            for object_id in own_root_queued:
                outbox.queue_write(self._db, object_id)
            if own_root_sent and own_root["dek_id"]:
                # Its key goes along: the server takes a member's top-level
                # folder only sealed with a key of theirs it holds (TL7).
                pushed = self._db.get_meta_json("pushed_dek_versions") or {}
                pushed.pop(own_root["dek_id"], None)
                self._db.set_meta_json("pushed_dek_versions", pushed)
            held_ids = sorted(retired_held)
            as_they_are = held_ids + (
                [i for i in (own_root["id"], own_root["dek_id"]) if i] if own_root else [])
            not_held = f" WHERE id NOT IN ({','.join('?' for _ in as_they_are)})" if as_they_are else ""
            for table in ("nodes", "entries", "deks"):
                self._db.execute(f"UPDATE {table} SET version = 0{not_held}", tuple(as_they_are))
            self._db.set_meta_json("foreign_dek_ids", [])
            self._db.set_meta_json(UNKNOWN_KEY_ENVELOPES_META, {})  # the snapshot decides
            self._db.set_meta_json(LOG_REFUSED_ENVELOPES_META, {})  # what it refuses is held again below
            # What a retired key signed that the server still serves; the rest
            # of the old hold the server no longer serves (the hold's way out).
            self._db.set_meta_json(pending_states.RETIRED_KEY_HELD_META, retired_held)
            # R13 sa3: so for what waited for a signer's key change. Every
            # copy the server holds was judged above (a key change still to
            # confirm refuses the resync there). A copy only a lost or
            # restored server had served came back on the next pull: signed
            # by a key since retired it waited for good, and with a signer
            # the server no longer knows it refused that pull and every
            # other (pending_states.held_for_their_signer).
            self._db.set_meta_json(pending_states.KEY_CHANGE_HELD_META, {})
            self._db.set_meta_json(pending_states.RESYNC_LEFT_UNSENT_META, left_unsent)
            self._db.set_meta_json(pending_states.DROPPED_HELD_META, {})  # the whole list was read
            self._db.execute(
                f"UPDATE dek_archive SET version = 0 WHERE id NOT IN ({','.join('?' for _ in lost_archives)})",
                tuple(lost_archives))
            self._db.execute("DELETE FROM audit_dag_edges")

            self._pulled_dek_ids, self._pulled_moves = [], []
            self._pulled_archive_successors = set()
            self._new_unbound_dek_ids: set[str] = set()
            unauthorized = self._unauthorized_writes(objects, full=True)
            unauthorized -= self._writes_to_reseal_on_retired_keys(objects, unauthorized)
            # R16-N8: the server's copy is refused (the log keeps a re-key the
            # restore lost: that copy is on the replaced key). This device's
            # own confirmed copy stays and goes back; dropped, the item was
            # gone on every device. A copy the server confirmed, not a merge.
            # R12 seed 120506 (@74): so does one the server lost with the
            # folder key the log names (_own_keys_the_log_names).
            served = set(ids_by_type["node"]) | set(ids_by_type["entry"])
            kept_sent = {
                table: {
                    i: v for i, v in own_sent[table].items()
                    if i in unauthorized or (i not in served and held_on.get(i) in log_named)
                }
                for table in own_sent
            }
            # R13 i9: and what others wrote there and this device took.
            for table, rows in accepted.items():
                kept_sent[table].update(
                    {i: v for i, v in rows.items() if i not in served and held_on.get(i) in log_named})
            server_copies = {obj["id"]: obj for obj in objects}
            waits_for_its_folder = self._kept_below_a_refused_folder(kept_sent, server_copies)
            # R13 restore-2: and what it held of a writer who is out by now.
            for table, kept in resync_went_back.keep_of_a_writer_out(
                    self, accepted, unauthorized, server_copies).items():
                kept_sent[table].update(kept)
                waits_for_its_folder -= set(kept)  # no pull will take the server's copy
            went_back = resync_went_back.to_send_again(
                self, confirmed_folders, unauthorized, objects, set(ids_by_type["dek"]))
            for obj in self._order_pulled_objects(objects):
                if obj["id"] in unauthorized and obj["object_type"] in ("node", "entry"):
                    continue  # Review 7c10379 H4: its author could not write it there.
                self._apply_pulled_object(obj)
                if obj["object_type"] in ("node", "entry"):
                    self._record_server_seq(obj["id"], obj.get("commit_seq"), obj.get("modified_at"))
            self._bind_pulled_deks()
            self._resolve_entry_deks()

            self._db.execute("DELETE FROM sync_conflicts")

            def prune(table: str, object_ids: list[str]) -> None:
                if object_ids:
                    placeholders = ",".join("?" for _ in object_ids)
                    self._db.execute(
                        f"DELETE FROM {table} WHERE id NOT IN ({placeholders})",
                        tuple(object_ids),
                    )
                else:
                    self._db.execute(f"DELETE FROM {table}")

            # R11-close-3 (manual stateful-deep 47546441710, TeamLogMachine):
            # an own grant the server lost goes, but its member could take the
            # key while the server held it. One queued for removal keeps that
            # key named for its re-key (withdrawn_holder_keys); dropped, the
            # queue re-keyed nothing and the revoked member kept the key.
            queued = set(pending_states.revocation_queue(self._db))
            if queued:
                served = set(ids_by_type["envelope"])
                for row in self._db.fetchall(
                    "SELECT id, dek_id, user_id FROM access_envelopes WHERE created_by = ?",
                    (self._db.get_meta("user_id"),),
                ):
                    if row["user_id"] in queued and row["id"] not in served:
                        pending_states.note_withdrawn_holder(self._db, row["dek_id"], row["user_id"])
            # R13 removed-holds-key: so is every own envelope the server lost
            # (its member could take the key); one the log removed is queued.
            lost_grant_keys.note_dropped_envelopes(
                self._db, self._user_id, set(ids_by_type["envelope"]) | set(log_named_envelopes))
            lost_grant_keys.queue_removed_holders(self._db, self._user_id)
            prune("access_envelopes", ids_by_type["envelope"] + log_named_envelopes)
            for envelope_id in log_named_envelopes:
                outbox.requeue(self._db, outbox.ENVELOPE, envelope_id)
            for envelope_id, grant in unsent_grants.items():
                outbox.put(self._db, outbox.TEAM_GRANT, grant, envelope_id)
            prune("dek_archive", ids_by_type["dek_archive"] + lost_archives)
            kept_back = drop_refused.kept_put_back(put_back, unauthorized)
            prune("entries", [i for i in ids_by_type["entry"] if i not in unauthorized] + held_ids
                  + list(kept_sent["entries"]) + list(kept_back["entries"]))
            prune("audit_log", ids_by_type["audit"])
            prune("nodes", [i for i in ids_by_type["node"] if i not in unauthorized] + held_ids + (
                [own_root["id"]] if own_root else []) + list(kept_sent["nodes"]) + list(went_back)
                + list(kept_back["nodes"]))
            self._db.execute(
                "DELETE FROM object_server_seq WHERE object_id NOT IN "
                "(SELECT id FROM nodes UNION SELECT id FROM entries)"
            )
            self._db.execute(
                "DELETE FROM object_server_time WHERE object_id NOT IN "
                "(SELECT id FROM nodes UNION SELECT id FROM entries)"
            )
            self._db.execute("DELETE FROM vault_meta WHERE key IN (?, ?)", (SERVER_ROLLBACK_META, REJOINED_META))
            self._db.set_meta_json(RESEED_ARCHIVES_META, lost_archives)
            sync_reask.forget(self._db)
            self._detach_orphan_deks()
            kept_dek_ids = list(ids_by_type["dek"]) + ([own_root["dek_id"]] if own_root and own_root["dek_id"] else [])
            kept_dek_ids += self._own_deks_still_in_use(own_wraps, kept_dek_ids)
            kept_dek_ids += [dek_id for dek_id in [*log_named, *earlier_keys] if dek_id not in kept_dek_ids]
            local_audit_ids = [
                row["id"] for row in self._db.fetchall("SELECT id FROM deks WHERE scope = 'audit'")
            ]
            if not set(local_audit_ids) & set(kept_dek_ids):
                # The server holds no labelled audit DEK (legacy rows carry no
                # scope): keep this device's own, pushed with the next sync,
                # so the checkpoint can still be sealed.
                kept_dek_ids += local_audit_ids
                # Goal #369: the wrap is bound to its version.
                pushed = self._db.get_meta_json("pushed_dek_versions") or {}
                for dek_id in local_audit_ids:
                    self._db.execute(
                        "UPDATE deks SET version = ? WHERE id = ? AND version = 0",
                        (audit_versions.get(dek_id, 1), dek_id),
                    )
                    pushed.pop(dek_id, None)
                self._db.set_meta_json("pushed_dek_versions", pushed)
            prune("deks", kept_dek_ids + held_ids)
            self._drop_rekeys_the_server_lost(ids_by_type["dek"])
            self._rebind_nodes_of_pruned_deks()
            # Review d615826: history is local only; only what lost its entry
            # or its key goes. R1: a key kept in key_store is not lost.
            self._db.execute(
                "DELETE FROM entry_history WHERE entry_id NOT IN (SELECT id FROM entries) "
                "OR dek_id NOT IN (SELECT id FROM deks UNION SELECT id FROM key_store)"
            )
            for table, kept in kept_back.items():  # review 8 B1: as the device holds them, not sent
                for obj_id, version in kept.items():
                    self._db.execute(f"UPDATE {table} SET version = ? WHERE id = ?", (version, obj_id))
            for table, kept in kept_sent.items():
                for obj_id, version in kept.items():
                    self._db.execute(f"UPDATE {table} SET version = ? WHERE id = ?", (version, obj_id))
                    server_copy = server_copies.get(obj_id)
                    if obj_id in waits_for_its_folder or (  # web-p7 review 7 B2: kept, not sent
                        server_copy is not None and resync_went_back.resend_refused(self, server_copy, objects)
                    ):
                        continue
                    outbox.queue_write(self._db, obj_id)
                    if server_copy is not None:
                        self._set_base(
                            obj_id, server_copy.get("version", 1), server_copy["payload_hash"],
                            parent=server_copy.get("parent_ref") or "",
                        )
            self._restore_own_dek_wraps({**own_wraps, **{d: named_wraps[d] for d in [*log_named, *earlier_keys]}}, objects)
            resync_went_back.send_again(self, went_back, confirmed_folders)
            self._validate_audit_dag()
            if self.has_pending_key_change() and self._dek_mgr is not None:
                # SM40: allowed with a change that re-wraps the server's DEKs,
                # but only if they are under the KEK it replaces.
                for obj in objects:
                    if obj["object_type"] != "dek" or obj.get("is_deleted"):
                        continue
                    if self._signer_id(obj) != self._user_id:  # INV-3
                        continue
                    row = self._db.fetchone(
                        "SELECT encrypted_dek, version FROM deks WHERE id = ?", (obj["id"],)
                    )
                    if row is not None and not self._dek_mgr.can_unwrap(
                        obj["id"], bytes(row["encrypted_dek"]), row["version"]
                    ):
                        raise RuntimeError(pending_states.KEY_CHANGE_BLOCKS_RESYNC)

            served_roots = [
                obj["id"]
                for obj in objects
                if obj["object_type"] == "node"
                and not obj.get("parent_ref")
                and not obj.get("is_deleted", 0)
                and not is_personal_root(self._db, self._dek_mgr, obj["id"])  # TL7
            ]
            # R13 sa4 (review): which served root this device takes is the
            # pull's rule (one its keys open, the account's own first). The
            # first one served took the mark before: with a member's top-level
            # folder ahead of the account's root, a folder this device cannot
            # open, and the whole tree was hidden on it for good.
            top_rows = {row["id"]: row for row in self._db.fetchall(
                "SELECT id, dek_id FROM nodes WHERE parent_id IS NULL AND is_deleted = 0")}
            served_rows = [top_rows[i] for i in served_roots if i in top_rows]
            adopted = served_root_to_adopt(self._db, self._dek_mgr, served_rows)
            # Stateful test SM81: the vault's root stays when it holds
            # something, the server has no root this device opens (a team
            # member: the organisation's root has no key to share), or it is
            # one of the server's.
            local_root = self._db.get_meta("root_node_id")
            if local_root and not is_personal_root(self._db, self._dek_mgr, local_root) and self._db.fetchone(
                "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0 AND parent_id IS NULL", (local_root,)
            ) and (
                local_root in served_roots or adopted is None or self._db.fetchone(
                    "SELECT 1 FROM nodes WHERE parent_id = ? UNION ALL SELECT 1 FROM entries WHERE node_id = ?",
                    (local_root, local_root),
                )
            ):
                adopted = None  # the root stays
            else:
                # With none that opens and no root of this vault's own, no
                # mark: one on a folder this device cannot open stayed for
                # good; an empty one the next pull sets (_adopt_server_root).
                self._db.set_meta("root_node_id", adopted["id"] if adopted else "")
            if adopted is not None and own_root is not None:
                # R13 sa4: a served root this device opens took the mark (a
                # device whose connect pull was refused resyncs first). The
                # root this vault made for itself is then no structure: empty,
                # and not on the server (never, or a restore lost it and
                # another device made this one: phone-check). As in a pull's
                # adoption it goes; kept and queued, it went up as a second
                # top-level folder 'Root' on every device of the account.
                drop_unsent_root(self._db, self._dek_mgr, own_root["id"], own_root["dek_id"], ids_by_type["dek"])
            self._reattach_orphans()
            if rotation:
                from .crud import reseal_envelopes_for_rotation

                pending_states.clear_rekey_batch(self._db)
                reseal_envelopes_for_rotation(
                    self._db, self._dek_mgr, self._user_id, self._keypair, rebuild=True)

            self._hold_verified()
            key_store.keep_all_openable(self._db, self._dek_mgr)  # R1: what the server's copy opens
            state_hash = self._compute_state_hash()
            self._save_sync_checkpoint(max_seq, state_hash)
            # Review a159e97: a snapshot whose newest commits were collected
            # tombstones ends below the GC floor; from there every delta pull
            # was refused with 410 for good.
            self._db.set_meta(
                "last_known_commit_seq",
                str(cursor_after(0, max_seq, gc_floor, resp.get("head_commit_seq"))),
            )
            self._db.execute("DELETE FROM vault_meta WHERE key = ?", (pending_states.JOINED_UNPULLED,))
            self._advance_commit_anchor(max_seq, resp.get("max_token"), reset=True)
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

        self._push_cache.clear()
        # R16-N21: a folder key the server never got folded away first, as in a push.
        self.fold_unlogged_folder_keys()
        self._follow_pulled_moves()
        self._reseal_under_successors()
        self._grant_again_on_successors()
        return {
            "lost_grants": self._grants_the_server_lost(grants_held),
            # R13 i9: what this device held and the server that went back never had.
            "lost_by_server": {
                table: [i for i in rows if not self._db.fetchone(f"SELECT 1 FROM {table} WHERE id = ?", (i,))]
                for table, rows in accepted.items() if server_lost_data
            },
            "pulled": len(objects),
            "skipped": 0,
            "max_commit_seq": max_seq,
            "full_resync": True,
            "dirty_exported": len(dirty_objects),
            "saved_to": str(exported),
            "state_hash": state_hash,
            "tofu_warnings": list(self._tofu_warnings),
        }
