"""What goes out, and when it has arrived (package 3.2; part of SyncClient, sync_client.py).

Only a pull ends or moves an unsent edit. The server's "accepted" changes
nothing in it: "the server took it, no pull yet", "the answer was lost" and
"the request was lost" are one state, and in all three the row is sent again.
The same bytes get "already there"; what was typed since is refused because of
its base, the pull brings this account's own copy and the next round sends the
rest. So ``push`` works in rounds, and each round ends with a pull.
"""

from __future__ import annotations

from . import oplock, pending_states
from .bring_home import bring_home
from .own_text import typed
from .rekey_trash import refused_server_copy
from .schema import row_payload_hash
from .sync_common import logger
from .team_folders_home import bring_removed_members_folders_home

MAX_ROUNDS = 3
# What a pull tells once; everything else it tells again while it is so.
_TOLD_ONCE = ("equivocations", "served_older", "replaced_at_rejoin", "tofu_warnings", "removed_unauthorized")

_UNSENT = (
    "SELECT t.id, t.{parent} AS parent, t.version, t.is_deleted, t.base_version, t.base_hash, t.base_parent, "
    "t.encrypted_meta, {data} AS encrypted_data, "
    "(SELECT MAX(s.version) FROM object_sent_version s WHERE s.object_id = t.id) AS sent, "
    "EXISTS (SELECT 1 FROM sync_conflicts c WHERE c.object_id = t.id) AS asked "
    "FROM {table} t JOIN outbox o ON o.kind = 'write' AND o.object_id = t.id"
)


def unsent_rows(db) -> dict[str, dict]:
    """The folders and items with a queued write, as they lie here."""
    return {
        row["id"]: {**dict(row), "type": kind}
        for kind, table, parent, data in (("node", "nodes", "parent_id", "NULL"),
                                          ("entry", "entries", "node_id", "t.encrypted_data"))
        for row in db.fetchall(_UNSENT.format(table=table, parent=parent, data=data))
    }


def _form(row: dict) -> tuple:
    """What a request says of an unsent row: sent again as this, it gets the same answer."""
    return (row["id"], row["version"], row_payload_hash(row["encrypted_meta"], row["encrypted_data"]),
            row["parent"], row["is_deleted"], row["base_version"], row["base_hash"])


class SendMixin:
    """SyncClient methods: the rounds of a push, and which unsent edits go."""

    @oplock.held
    def push(self) -> dict:
        """Push dirty objects to server.

        Returns: {accepted: [{id, commit_seq}], conflicts: [{id, error}]}

        ``accepted``: what the server took. An edit stays unsent here until a
        pull brings it; one that waited or was refused goes again when that
        pull made it possible. An edit with an open question (keep mine or
        theirs) never goes and is named in ``conflicts``. ``pulled``: what the
        pulls had to ask or to warn about. ``not_confirmed``: the last pull
        failed; what went out stays marked unsent until the next one.
        """
        self._tried = set()
        resp = self._push_round()
        for more in range(MAX_ROUNDS - 1, -1, -1):
            if not self._closing_pull(resp) or not more:
                break
            resp = self._joined(resp, self._push_round())
        self._name_what_stays(resp)
        bring_home(self)
        bring_removed_members_folders_home(self)
        return resp

    def _closing_pull(self, resp: dict) -> bool:
        """The pull that ends a round; whether an edit that waited or was refused
        can go now. None when nothing was sent and nothing waits, while a re-seed or
        rejoin is unfinished (it pulls itself), and once the server went back.
        That it fails is no failure of the push."""
        if resp.get("rollback_warning") or pending_states.reseed_state(self._db) or not (
                unsent_rows(self._db) or resp.get("accepted") or resp.get("conflicts")):
            return False
        resp.pop("not_confirmed", None)
        try:
            pulled = self.pull()
        except Exception as exc:  # noqa: BLE001 - what was sent is sent, whatever the pull met
            logger.warning("Sent, but not confirmed yet: %s", exc)
            resp["not_confirmed"] = str(exc) or repr(exc)
            return False
        before = resp.get("pulled") or {}
        resp["pulled"] = {**pulled, **{
            key: before[key] + pulled[key] if pulled.get(key) else before[key]  # a list, or how many
            for key in _TOLD_ONCE if before.get(key)}}
        if pulled.get("rollback_warning"):
            resp["rollback_warning"] = pulled["rollback_warning"]
            return False
        refused = {c.get("id"): c for c in resp.get("conflicts") or []}
        return any(
            not row["asked"] and (
                # A copy only this pull showed, and no log takes: the change goes above it (_goes_above).
                refused_server_copy(self._db, row["id"], refused.get(row["id"]) or {})
                or _form(row) not in self._tried
                and (row["id"] in refused or row["id"] in self._waits and pulled.get("pulled")))
            for row in unsent_rows(self._db).values())

    @staticmethod
    def _joined(before: dict, now: dict) -> dict:
        """One result of two rounds: what the later one says of an object counts."""
        said = {o.get("id") for o in (now.get("accepted") or []) + (now.get("conflicts") or [])}
        return {**({"pulled": before["pulled"]} if "pulled" in before else {}), **now, **{
            key: [o for o in before.get(key) or [] if o.get("id") not in said] + list(now.get(key) or [])
            for key in ("accepted", "conflicts")}}

    def _name_what_stays(self, resp: dict) -> None:
        """``conflicts`` and ``reseal_waits`` as the last pull left them: an edit
        with an open question is named, one the pull settled no more."""
        unsent = unsent_rows(self._db)
        asked = [{"id": r["object_id"], "error": "conflict", "server_version": r["server_version"],
                  "server_payload_hash": r["server_payload_hash"]}
                 for r in self._db.fetchall(
                     "SELECT object_id, server_version, server_payload_hash FROM sync_conflicts ORDER BY object_id")
                 if r["object_id"] in unsent]
        settled = {r["id"] for r in self._db.fetchall("SELECT id FROM nodes UNION ALL SELECT id FROM entries")}
        settled -= unsent.keys()
        settled |= {c["id"] for c in asked}
        resp["conflicts"] = [c for c in resp.get("conflicts") or [] if c.get("id") not in settled] + asked
        resp.pop("reseal_waits", None)
        waits = {i: why for i, why in self._waits.items() if i in unsent and not unsent[i]["asked"]}
        if waits:
            resp["reseal_waits"] = waits
        if resp.get("accepted") or resp["conflicts"] or waits:
            resp.pop("message", None)

    def _to_send(self, waits: dict) -> list[dict]:
        """The objects this round sends: not the items that wait (``waits``: id
        -> why; review 9 E3: they went under the key a removed member reads),
        nor an edit with an open question. What a waiting re-key names goes
        with it as ever."""
        batch = set(pending_states.rekey_batch(self._db).get("object_ids") or [])
        self._waits, asked = dict(waits), set()
        with self._db.transaction():
            for row in unsent_rows(self._db).values():
                if row["id"] in batch or row["id"] in self._waits:
                    continue
                if row["asked"]:
                    asked.add(row["id"])
                    continue
                try:
                    if typed(self._dek_mgr, row["id"])[0]:
                        self._number(row)
                except RuntimeError as exc:  # it does not open now
                    self._waits[row["id"]] = str(exc)
            self._tried |= {_form(row) for row in unsent_rows(self._db).values()
                            if row["id"] not in self._waits and row["id"] not in asked}
        return [obj for obj in self._collect_dirty_objects() if obj["id"] not in self._waits and obj["id"] not in asked]

    def _number(self, row: dict) -> None:
        """What was typed goes out as it lies when its number is above its base
        and above everything else sent under one; else it is sealed again above
        both (a question answered with "mine" leaves that to this)."""
        base, sent = row["base_version"] or 0, row["sent"] or 0
        held = row_payload_hash(row["encrypted_meta"], row["encrypted_data"])
        if row["version"] > max(base, sent) or (
                row["version"] == sent > base and self._own_sent_version(row["id"], sent, held)):
            return
        self._rebase_local(row["id"], row["type"], base, row["base_hash"], server_parent=row["base_parent"])
        if row["base_version"] is None:  # never in step with the server: it still goes as a new object
            self._set_base(row["id"], None, None)
