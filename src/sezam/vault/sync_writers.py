"""Pulled folders and items their author could not write.

Review 7c10379 H4: the personal-tree start of d615826 let a read-only member
write folders directly below the shared root, sealed with the root's shared
key, and items in them ('IT - new VPN login') that colleagues saw as the
company's own. The server refuses that since b8c3cb8; this is the client
side, for what such a server already stored and for a server that lies.

Part of SyncClient (sync_client.py). The rules are the core's
(core/src/authority.rs), judged by signatures, not by the unsigned owner_id.
Without a team log the organisation is one account (ROOT_CAUSE_PLAN S6): a
folder or item another account signed is not applied, and is judged again
once a log is held. With a log a team folder's content is the log's, and
outside team folders only the log's admins write directly below a top-level
node besides this account and - a folder only - its author under a key of
the author's own (a personal folder), inside which everything is sealed
with its owner's own keys. Anything else is not applied, nor anything below it.
"""

from __future__ import annotations

import base64
from typing import Optional

from .. import teamlog
from . import outbox, pending_states, sync_core, unnamed_removal
from .misplaced import OTHER_FOLDERS_KEY, OTHER_KEY_WRITES_META, belongs_to_its_key, edits_what_is_held, one_key_payload
from .schema import row_payload_hash
from .sync_common import (
    CONFIRMED_MEMBER_KEYS_META,
    logger,
    queued_for_removal,
)
from .team_log_local import log_admins

# id -> parent of a pulled folder or item that was not applied (and below it).
IGNORED_WRITES_META = "ignored_unauthorized_writes"
# Signer of each pulled key that names no folder (a member's personal key).
DEK_SIGNERS_META = "personal_dek_signers"
# Member's personal folder directly below a top-level node -> its member.
PERSONAL_TREES_META = "member_personal_trees"
# Set once the local tables were checked against the server's whole state.
WRITES_AUDITED_META = "unauthorized_writes_audited"
# id -> pulled folder or item (as the server sent it) written below a folder
# this device did not know; judged once that folder is known (review a159e97 H2).
DEFERRED_WRITES_META = "writes_below_unknown_folders"
# id -> pulled folder or item (as the server sent it) the team log refused
# because its author had no write access there; applied once the log gives it
# (review 8595ec1, R10-C: what a founding hid came back only by a full resync).
LOG_REFUSED_WRITES_META = "writes_without_log_write_access"
NO_WRITE_ACCESS = "team log gives no write access here"
# R16-Z SM26a: id -> pulled folder or item refused as sealed with a key the
# team log does not know (a server that lost the records naming it), judged
# again once the log names that key; and id -> one not applied because the
# folder above it was not, judged again with that folder.
UNKNOWN_KEY_WRITES_META = "writes_on_keys_the_log_lacks"
UNKNOWN_KEY = "sealed with a key the team log does not know"
# R19 (SecondAdminMachine@43): id -> pulled envelope (as the server sent it) of
# another account on a key the team log did not name yet, applied once it does.
# A server that lost the records naming a re-key's key put them back later;
# dropped, the member's envelope on that key never came again in a delta pull
# and the member lost the folder ('No authorized team envelope opens this key').
UNKNOWN_KEY_ENVELOPES_META = "envelopes_on_keys_the_log_lacks"
# R13 (r12 sa, probe of run 48687804982): id -> pulled envelope (as the server
# sent it) on a folder's current key that the team log refused, applied once
# the log takes it. The server lost its log and took back another device's
# shorter copy, without the grant; the device that made the grant makes its
# access.set again with its next push. A device that pulled in between (the
# member's own, another of the admin's) refused the envelope and forgot it: no
# delta pull sends it again, so the member's desktop never opened the folder
# the log gave it, and nothing there said so. And a member removed in that
# window on a device that had forgotten the envelope left nothing to re-key:
# this account's own kept envelope goes to the removal's re-key instead.
LOG_REFUSED_ENVELOPES_META = "envelopes_the_log_does_not_take_yet"
BELOW_REFUSED_WRITES_META = "writes_below_refused_folders"
# R11-P1-1 follow-up: id -> pulled folder or item the core refused as in a
# cycle (or below 64 folders). An unsent crossed move of this device closes
# that cycle until the server refuses it (SM22); judged again on every pull.
CYCLE_REFUSED_WRITES_META = "writes_in_a_cycle"
TOO_DEEP = "more than 64 folders above it, or a cycle"
# id -> [version, payload_hash] of the server copy last refused here (not
# applied). R16-Z SM4: a refused re-key batch builds on it when it rebases.
REFUSED_COPIES_META = "refused_server_copies"
# R13 rekey-net: id -> payload_hash of the one last refused for its author, whom
# the log gives no write access: only over it does a reseal put the older copy.
AUTHOR_REFUSED_META = "refused_server_copies_by_author"

def _head(obj: dict) -> str:
    """The start of a pulled object's payload (hex): enough for its header.
    Empty (no key named) for an item sealed with two keys (one_key_payload)."""
    try:
        payload = base64.b64decode(obj.get("payload") or "")
    except ValueError:
        return ""
    return payload[:57].hex() if one_key_payload(obj.get("object_type") or "", payload) else ""


def _sealing_dek_id(obj: dict) -> Optional[str]:
    """The key named in a folder's meta or an item's meta header (the core's rule)."""
    return sync_core.call("authority_sealing_dek_id", object_type=obj.get("object_type") or "", head=_head(obj))


class WritersMixin:
    """SyncClient methods: skip pulled writes their author had no right to."""

    def _vouched_writers(self) -> set[str]:
        """Accounts this device has its own evidence for (capability run 196):
        this account, a member whose fingerprint it confirmed, a member it
        granted a key. Being an admin is the server's word alone (a flag it
        sets; an account it made can sign an admin-only object it takes)."""
        vouched = {self._user_id}
        confirmed = self._db.get_meta_json(CONFIRMED_MEMBER_KEYS_META) or {}
        for row in self._db.fetchall("SELECT user_id, fingerprint FROM known_keys"):
            if confirmed.get(row["user_id"]) == row["fingerprint"]:
                vouched.add(row["user_id"])
        vouched.update(
            row["user_id"] for row in self._db.fetchall(
                "SELECT DISTINCT user_id FROM access_envelopes WHERE created_by = ?", (self._user_id,)
            )
        )
        return (vouched - queued_for_removal(self._db)) | {self._user_id}

    def _with_held_back_writes(self, objects: list[dict]) -> list[dict]:
        """``objects`` plus the writes held back before (review a159e97 H2):
        the core judges them again with the batch and holds back the ones
        whose folder is still not known. A newer copy in the batch replaces
        the held one. Call inside the pull's transaction, before
        _unauthorized_writes."""
        objects = self._with_writes_the_log_now_allows(objects)
        deferred = self._db.get_meta_json(DEFERRED_WRITES_META) or {}
        in_batch = {obj.get("id") for obj in objects}
        revived = [obj for obj_id, obj in deferred.items() if obj_id not in in_batch]
        return revived + objects if revived else objects

    def _with_writes_the_log_now_allows(self, objects: list[dict]) -> list[dict]:
        """``objects`` plus the writes refused for want of write access whose
        author the team log now lets write in the team folder above them, the
        ones refused for a key the log now names, and what was below them."""
        self._revived_write_ids: set[str] = set()
        in_batch = {obj.get("id") for obj in objects}
        # One under another folder's key too: the folder above it may have gone back.
        again = {**(self._db.get_meta_json(CYCLE_REFUSED_WRITES_META) or {}),
                 **(self._db.get_meta_json(OTHER_KEY_WRITES_META) or {})}
        cycled = [obj for obj_id, obj in again.items() if obj_id not in in_batch]
        objects = cycled + objects
        self._revived_write_ids = {obj["id"] for obj in cycled}
        refused = self._db.get_meta_json(LOG_REFUSED_WRITES_META) or {}
        unknown_key = self._db.get_meta_json(UNKNOWN_KEY_WRITES_META) or {}
        below = self._db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}
        envelopes = self._db.get_meta_json(UNKNOWN_KEY_ENVELOPES_META) or {}
        not_taken = self._db.get_meta_json(LOG_REFUSED_ENVELOPES_META) or {}
        team = self.team_state() if refused or unknown_key or below or envelopes or not_taken else None
        if team is None:
            return objects
        in_batch = {obj.get("id") for obj in objects}
        revived = [
            obj for obj_id, obj in envelopes.items()
            if obj_id not in in_batch and obj.get("parent_ref") in team.dek_index
        ]
        # This account's own to a member the log has removed: the grant will
        # not be made again. Refused again, and held there for the removal's
        # re-key, which withdraws it (_apply_envelope, R16-N8). Anybody's to a
        # member removed while the log did not name them (unnamed_removal).
        def to_removed(obj: dict) -> bool:
            return obj.get("parent_ref") in team.dek_index and unnamed_removal.goes_with_their_rekey(
                self, team, self._signer_id(obj), obj.get("target_user_id") or "", obj["parent_ref"])

        # Judged by the rule every pulled envelope is (_apply_envelope judges
        # it once more); one whose key the log replaced meanwhile never is.
        waits = {
            obj_id: obj for obj_id, obj in not_taken.items()
            if (found := team.dek_index.get(obj.get("parent_ref"))) is None
            or teamlog.current_key(team, found[0]) == obj.get("parent_ref") or to_removed(obj)
        }
        if len(waits) != len(not_taken):
            self._db.set_meta_json(LOG_REFUSED_ENVELOPES_META, waits)
        revived += [
            obj for obj_id, obj in waits.items()
            if obj_id not in in_batch and obj.get("parent_ref") in team.dek_index
            and (to_removed(obj) or (target := team.members.get(obj.get("target_user_id") or "")) is not None
                 and teamlog.envelope_valid(
                     team, self._signer_id(obj), obj.get("target_user_id") or "", obj.get("parent_ref") or "",
                     obj.get("access_level"), target.encryption_pk))
        ]
        revived += [
            obj for obj_id, obj in unknown_key.items()
            if obj_id not in in_batch and _sealing_dek_id(obj) in team.dek_index
        ]
        for obj_id, obj in refused.items():
            current = obj_id if obj_id in team.folders else obj.get("parent_ref")
            for _ in range(64):
                if current is None or current in team.folders:
                    break
                row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (current,))
                current = row["parent_id"] if row else None
            if (
                obj_id not in in_batch and current is not None
                and teamlog.may_write(team, current, self._signer_id(obj))
            ):
                revived.append(obj)
        ignored = self._db.get_meta_json(IGNORED_WRITES_META) or {}
        judged = in_batch | {obj["id"] for obj in revived}
        waiting = {obj_id: obj for obj_id, obj in below.items() if obj_id not in in_batch}
        progress = True
        while progress:
            progress = False
            for obj_id, obj in list(waiting.items()):
                parent = obj.get("parent_ref")
                if parent in judged or parent not in ignored:
                    revived.append(obj)
                    judged.add(obj_id)
                    del waiting[obj_id]
                    progress = True
        self._revived_write_ids |= {obj["id"] for obj in revived}
        return revived + objects if revived else objects

    def _unauthorized_writes(
        self, objects: list[dict], full: bool = False, accepted: Optional[dict] = None,
    ) -> set[str]:
        """Ids of pulled folders and items not to apply. Call inside the pull's
        transaction; ``full`` for a full resync's complete snapshot;
        ``accepted``: id -> parent of the folders of the same batch applied
        (walked only, as held ones are, in place of the rows they replace).

        The rules are the core's (core/src/authority.rs, the web's and the
        phone's too; docs/CORE_UNIFICATION.md U5). This device judges each
        batch against its database, so the core gets what it holds as
        context: its folders (walked only), the ids it did not apply, the
        keys and personal trees it learned, its write grants, the accounts it
        vouches for and what it holds back. Storing a held-back write and
        judging it again once its folder arrives stay here.
        """
        def stored(key: str) -> dict:
            return {} if full else dict(self._db.get_meta_json(key) or {})

        dek_signers, ignored, personal = (
            stored(DEK_SIGNERS_META), stored(IGNORED_WRITES_META), stored(PERSONAL_TREES_META)
        )
        deferred = stored(DEFERRED_WRITES_META)
        no_access = stored(LOG_REFUSED_WRITES_META)
        unknown_key = stored(UNKNOWN_KEY_WRITES_META)
        below_refused = stored(BELOW_REFUSED_WRITES_META)
        cycled = stored(CYCLE_REFUSED_WRITES_META)
        other_key = stored(OTHER_KEY_WRITES_META)
        kept = self._db.get_meta_json(OTHER_KEY_WRITES_META) or {}
        refused_copies = stored(REFUSED_COPIES_META)
        by_author = stored(AUTHOR_REFUSED_META)
        judged = self._order_pulled_objects(objects)
        was_held = set(deferred)
        for obj in judged:
            if obj.get("object_type") in ("node", "entry"):
                deferred.pop(obj["id"], None)  # this copy decides now
                no_access.pop(obj["id"], None)
                unknown_key.pop(obj["id"], None)
                below_refused.pop(obj["id"], None)
                cycled.pop(obj["id"], None)
                other_key.pop(obj["id"], None)

        team = self._judged_team = self.team_state()
        previous = self._authority_previous(judged)
        # Review 1141a20 H6: with a team log only the accounts it made admin
        # are admins, and no unsigned access_level grants write.
        with_team = {} if team is None else {
            "team_admins": sorted(log_admins(self._db, team)), **teamlog.core_argument(team)
        }
        verdict = sync_core.call(
            "authority_unauthorized_writes",
            objects=[self._authority_object(obj) for obj in judged],
            own_user_id=self._user_id,
            previous=previous,
            context={
                **self._authority_context(judged, previous, ignored, dek_signers, personal, accepted),
                # Review a159e97 H2 (the core holds back): before, a write below
                # an unknown folder passed and the reattach hung it below the
                # root; one by an account vouched for is applied (as an orphan,
                # review d150605 #1).
                "vouched": sorted(self._vouched_writers()),
            },
            **with_team,
        )
        held = set(verdict["held"])
        if not full:
            # web-p7 review 4 B2: only the moves taken can take a subtree too
            # deep; a refused one never lands (a forged chain of 63 refused
            # moves had the audit delete this member's own Sub and x).
            taken = held | set(verdict["blocked"])
            self._audit_when_a_move_goes_too_deep([obj for obj in judged if obj["id"] not in taken], previous)
        by_id = {obj["id"]: obj for obj in judged}
        for obj_id in verdict["held"]:
            obj = by_id[obj_id]
            if obj_id not in was_held:
                logger.warning(
                    "Pulled %s %s below folder %s, which this device does not know; "
                    "held back until that folder arrives", obj["object_type"], obj_id, obj.get("parent_ref"),
                )
            deferred[obj_id] = obj
        blocked = set(verdict["blocked"])
        refusals = verdict["refusals"]
        below = set(verdict["below_refused"])
        for obj in judged:
            if obj.get("object_type") not in ("node", "entry") or obj["id"] in held:
                continue
            obj_id, parent = obj["id"], obj.get("parent_ref")
            if obj_id not in blocked:
                ignored.pop(obj_id, None)
                refused_copies.pop(obj_id, None)
                continue
            if obj_id in below:
                below_refused[obj_id] = obj
            elif obj_id in refusals:
                refusal = refusals[obj_id]
                logger.warning(
                    "Pulled %s %s below folder %s by %s: %s; not applied",
                    obj["object_type"], obj_id, parent, self._signer_id(obj), refusal,
                )
                if refusal == NO_WRITE_ACCESS:
                    by_author[obj_id] = obj.get("payload_hash")
                if refusal == NO_WRITE_ACCESS and not obj.get("is_deleted"):
                    no_access[obj_id] = obj
                elif refusal == UNKNOWN_KEY and not obj.get("is_deleted"):
                    unknown_key[obj_id] = obj
                elif refusal == TOO_DEEP:
                    cycled[obj_id] = obj
            else:
                logger.warning(
                    "Pulled %s %s below folder %s by %s, who may not write it there "
                    "or not under that key; not applied", obj["object_type"], obj_id, parent,
                    self._signer_id(obj),
                )
            # Judged while the key was its folder's current one, kept as judged:
            # after the re-key the same copy still comes home (bring_home.py),
            # its writer removed or not; one never judged so only lends its
            # contents to what is held here.
            if not obj.get("is_deleted") and (
                    obj_id in kept and kept[obj_id].get("client_signature") == obj.get("client_signature")
                    or (obj_id in below or refusals.get(obj_id) == OTHER_FOLDERS_KEY)
                    and belongs_to_its_key(team, obj, self._signer_id(obj))
                    # A team folder in the tree of who left (team_folders_home.py), its name under a key of theirs.
                    or team is not None and obj_id in team.folders and _sealing_dek_id(obj) not in team.dek_index
                    or edits_what_is_held(self._db, team, obj, self._signer_id(obj))):
                other_key[obj_id] = obj
            ignored[obj_id] = parent
            refused_copies[obj_id] = [obj.get("version"), obj.get("payload_hash")]

        self._db.set_meta_json(REFUSED_COPIES_META, refused_copies)
        self._db.set_meta_json(AUTHOR_REFUSED_META, by_author)
        self._db.set_meta_json(DEK_SIGNERS_META, verdict["personal_dek_signers"])
        self._db.set_meta_json(IGNORED_WRITES_META, ignored)
        self._db.set_meta_json(PERSONAL_TREES_META, verdict["personal_trees"])
        self._db.set_meta_json(DEFERRED_WRITES_META, deferred)
        self._db.set_meta_json(LOG_REFUSED_WRITES_META, no_access)
        self._db.set_meta_json(UNKNOWN_KEY_WRITES_META, unknown_key)
        self._db.set_meta_json(BELOW_REFUSED_WRITES_META, below_refused)
        self._db.set_meta_json(CYCLE_REFUSED_WRITES_META, cycled)
        self._db.set_meta_json(OTHER_KEY_WRITES_META, other_key)
        if full:
            self._db.set_meta(WRITES_AUDITED_META, "1")
        return (blocked & {obj["id"] for obj in judged}) | held

    def _authority_object(self, obj: dict) -> dict:
        """A pulled object as the core judges it: by the account whose
        signature verified, not the unsigned owner_id."""
        return {
            "id": obj["id"],
            "object_type": obj.get("object_type") or "",
            "parent_ref": obj.get("parent_ref"),
            "is_deleted": bool(obj.get("is_deleted")),
            "signer": self._signer_id(obj),
            "head": _head(obj),
        }

    def _authority_previous(self, judged: list[dict]) -> list[dict]:
        """The rows the pulled folders and items replace (where a removal or
        a move was). R16-N2 (nightly TeamLogMachine): a row with an unsent
        move left from the server copy it builds on, as web and phone do."""
        previous = []
        for obj in judged:
            kind = obj.get("object_type")
            if kind not in ("node", "entry"):
                continue
            table, column = ("nodes", "parent_id") if kind == "node" else ("entries", "node_id")
            row = self._db.fetchone(
                f"SELECT CASE WHEN {outbox.queued('t')} AND t.base_parent IS NOT NULL "
                f"THEN NULLIF(t.base_parent, '') ELSE t.{column} END AS parent, "
                f"t.encrypted_meta, t.is_deleted FROM {table} t WHERE t.id = ?",
                (obj["id"],),
            )
            if row is not None:
                previous.append({
                    "id": obj["id"], "object_type": kind, "parent_ref": row["parent"],
                    "is_deleted": bool(row["is_deleted"]), "head": bytes(row["encrypted_meta"])[:57].hex(),
                })
        return previous

    def _authority_context(
        self, judged: list[dict], previous: list[dict], ignored: dict,
        dek_signers: dict, personal: dict, accepted: Optional[dict] = None,
    ) -> dict:
        """What this device holds that the batch does not carry: the folders
        above the batch's (and above where it was), walked only."""
        batch = {obj["id"] for obj in judged}
        rekeyed = pending_states.rekey_batch(self._db).get("object_ids") or []
        batch_parents = {obj["id"]: obj.get("parent_ref") for obj in judged if obj.get("object_type") == "node"}
        known: dict[str, dict] = {}
        pending = [obj.get("parent_ref") for obj in judged] + [p["parent_ref"] for p in previous]
        seen: set[str] = set()
        while pending:
            node_id = pending.pop()
            if not node_id or node_id in seen or node_id in known:
                continue
            seen.add(node_id)
            if node_id in batch_parents:
                pending.append(batch_parents[node_id])
                continue
            if accepted and node_id in accepted:
                # The batch's copy, not the row it replaces (R13 d14-sa).
                known[node_id] = {"id": node_id, "object_type": "node", "parent_ref": accepted[node_id]}
                pending.append(accepted[node_id])
                continue
            # Where the server has it: a folder I moved can wait here for days, and what my other devices write in it
            # was refused by where it lies here, then replaced by what I typed next (recheck of package 3.2).
            # What a waiting re-key names is sealed for where it lies here, and goes with it (until 3.3).
            row = self._db.fetchone(
                "SELECT parent_id FROM nodes WHERE id = ?" if node_id in rekeyed else
                f"SELECT CASE WHEN {outbox.queued('n')} AND n.base_parent IS NOT NULL THEN NULLIF(n.base_parent, '') "
                "ELSE n.parent_id END AS parent_id FROM nodes n WHERE n.id = ?", (node_id,))
            if row is not None:
                known[node_id] = {"id": node_id, "object_type": "node", "parent_ref": row["parent_id"]}
                pending.append(row["parent_id"])
        context: dict = {
            "known_nodes": [node for node_id, node in known.items() if node_id not in batch],
            "refused": sorted(ignored),
            "personal_dek_signers": dek_signers,
            "personal_trees": personal,
        }
        return context

    def _audit_when_a_move_goes_too_deep(self, judged: list[dict], previous: list[dict]) -> None:
        """Review 13 (06c2adf) recommendation 7, capability run 1100: a folder
        the batch moves takes along the subtree this device holds, which the
        batch does not carry. When the deepest of it ends with 64 folders or
        more above it, a device pulling from 0 refuses that deep part and
        keeps the move; here the move lands and the held rows past the limit
        would stay. The audit after this pull judges the server's whole state
        as a pull from 0 does and removes them (_audit_applied_writes)."""
        from .crud import MAX_FOLDERS_ABOVE

        moved_from = {p["id"]: p["parent_ref"] for p in previous if p["object_type"] == "node"}
        batch_parents = {obj["id"]: obj.get("parent_ref") for obj in judged if obj.get("object_type") == "node"}
        for obj in judged:
            node_id = obj["id"]
            if (
                obj.get("object_type") != "node" or obj.get("is_deleted") or node_id not in moved_from
                or (obj.get("parent_ref") or None) == (moved_from[node_id] or None)
            ):
                continue
            above, current, walked = 0, obj.get("parent_ref"), set()
            while current and current not in walked and above < MAX_FOLDERS_ABOVE:
                walked.add(current)
                above += 1
                if current in batch_parents:
                    current = batch_parents[current]
                else:
                    row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (current,))
                    current = row["parent_id"] if row else None
            depth, layer, seen = 0, [node_id], {node_id}
            while layer and depth < MAX_FOLDERS_ABOVE:
                marks = ",".join("?" * len(layer))
                below = [row["id"] for row in self._db.fetchall(
                    f"SELECT id FROM nodes WHERE is_deleted = 0 AND parent_id IN ({marks})", tuple(layer))]
                if not below and not self._db.fetchone(
                    f"SELECT 1 FROM entries WHERE is_deleted = 0 AND node_id IN ({marks}) LIMIT 1", tuple(layer)
                ):
                    break
                depth += 1
                layer = [i for i in below if i not in seen]
                seen.update(layer)
            if depth and above + depth >= MAX_FOLDERS_ABOVE:
                self._db.execute("DELETE FROM vault_meta WHERE key = ?", (WRITES_AUDITED_META,))
                return

    def _audit_applied_writes(self) -> int:
        """Remove what an older client applied before this check (capability
        run 174): a delta pull never brings it again. Runs once, against the
        server's whole state; returns how many folders and items went."""
        resp = self._fetch_pull_pages(0, full_resync=True)
        objects = (resp or {}).get("objects")
        if not isinstance(objects, list):
            raise RuntimeError("Sync returned an invalid snapshot")
        for obj in objects:
            if not self._verify_object_signature(obj):
                raise RuntimeError(
                    f"Pull rejected object {obj.get('id', '?')}: {self._rejected(obj)}"
                )
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute("PRAGMA defer_foreign_keys = ON")
            judged, noted = self._without_copies_refused_here(objects)
            forged = sorted(self._unauthorized_writes(judged, full=True))
            for key, rows in noted.items():
                if rows:
                    self._db.set_meta_json(key, {**(self._db.get_meta_json(key) or {}), **rows})
            removed = 0
            if forged:
                marks = ",".join("?" for _ in forged)
                self._db.execute(f"DELETE FROM entry_history WHERE entry_id IN ({marks})", tuple(forged))
                for table in ("entries", "nodes"):
                    removed += self._db.execute(
                        f"DELETE FROM {table} WHERE id IN ({marks})", tuple(forged)
                    ).rowcount
                self._db.execute(f"DELETE FROM object_server_seq WHERE object_id IN ({marks})", tuple(forged))
                self._db.execute(f"DELETE FROM object_server_time WHERE object_id IN ({marks})", tuple(forged))
                self._detach_orphan_deks()
                self._reattach_orphans()
                seq = int(self._db.get_meta("last_known_commit_seq") or "0")
                self._save_sync_checkpoint(seq, self._compute_state_hash())
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise
        if removed:
            logger.warning("Removed %d folder(s)/item(s) their authors could not write there", removed)
        return removed

    # What a pull here noted for each copy it refused, kept over the audit.
    _REFUSAL_METAS = (
        REFUSED_COPIES_META, IGNORED_WRITES_META, DEFERRED_WRITES_META, LOG_REFUSED_WRITES_META,
        UNKNOWN_KEY_WRITES_META, BELOW_REFUSED_WRITES_META, CYCLE_REFUSED_WRITES_META, AUTHOR_REFUSED_META,
    )

    def _held_copy(self, obj: dict) -> Optional[list]:
        """[version, payload hash] of the server copy the row held for `obj`
        stands on: its base if a write of it is queued, else the row itself;
        None if this device holds no row of it."""
        table, data = ("nodes", "NULL") if obj["object_type"] == "node" else ("entries", "encrypted_data")
        row = self._db.fetchone(
            f"SELECT version, base_version, base_hash, encrypted_meta, {data} AS encrypted_data "
            f"FROM {table} WHERE id = ?", (obj["id"],))
        if row is None:
            return None
        if outbox.has_write(self._db, obj["id"]):
            return [row["base_version"], row["base_hash"]]
        return [row["version"], row_payload_hash(row["encrypted_meta"], row["encrypted_data"])]

    def _without_copies_refused_here(self, objects: list[dict]) -> tuple[list[dict], dict]:
        """web-p7 review 4 B2: the server's state the audit judges, without
        the copies a pull here refused (the very copy: same version and
        payload). Each is judged in the tree this device holds (its row,
        walked only), and what the pulls noted for it stays. Before, the
        audit judged a forged chain the pull had refused as the server's
        truth: everything below it was too deep and this member's own Sub
        and x were deleted, and with no record left the next pull took the
        forged moves. Review 5 B1: also the copies this device does not
        hold (its row stands on another copy): never applied here, they are
        the next delta pull's to judge, and before, a forged one the audit
        fetched first deleted the member's own row for good. Returns the
        copies to judge and, per meta, what the pulls noted for those set
        apart (to keep over the judgment)."""
        refused = self._db.get_meta_json(REFUSED_COPIES_META) or {}
        apart = set()
        for obj in objects:
            if obj.get("object_type") not in ("node", "entry"):
                continue
            server = [obj.get("version"), obj.get("payload_hash")]
            if obj.get("id") in refused and list(refused[obj["id"]]) == server:
                apart.add(obj["id"])
                continue
            # web-p7 review 5 B1: a copy this device does not hold (another
            # than its row's) was never applied here: the next delta pull
            # judges it, and the audit never deletes the row held for it.
            held = self._held_copy(obj)
            if held is not None and held != server:
                apart.add(obj["id"])
        noted = {
            key: {i: v for i, v in (self._db.get_meta_json(key) or {}).items() if i in apart}
            for key in self._REFUSAL_METAS
        }
        return [obj for obj in objects if obj.get("id") not in apart], noted
