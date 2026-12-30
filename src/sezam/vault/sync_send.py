"""What goes out, and when it has arrived (package 3.2; part of SyncClient, sync_client.py).

Only a pull ends or moves an unsent edit. The server's "accepted" changes
nothing in it: "the server took it, no pull yet", "the answer was lost" and
"the request was lost" are one state, and in all three the row is sent again.
The same bytes get "already there"; what was typed since is refused because of
its base, the pull brings this account's own copy and the next round sends the
rest. So ``push`` works in rounds, and each round ends with a pull.

And only here, right before it is sent, does an edit get its number, the key
its folder has now and a signature. Until then it lies under the key it was
typed under, which opens it (own_text.py).
"""

from __future__ import annotations

from typing import Callable, Iterator, Optional, Union

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import BlobKind, encrypt
from ..models import ulid_to_bytes
from . import key_wait, oplock, pending_states, queued_base
from .bring_home import bring_home
from .dek import KeyUnavailable
from .misplaced import SEALED_FOR_OTHERS, OtherReaders, header_key
from .own_text import NOT_OPENED, OwnText, open_row, typed, unsent_row
from .queued_base import carried_by_delete, leave_the_queue
from .rekey_trash import refused_server_copy
from .reseal_plan import confirmed_team
from .schema import row_payload_hash
from .sync_common import logger
from .team_folders_home import bring_removed_members_folders_home
from .team_log_local import local_team_state
from .team_log_state import log_read_once, team_folder_at_or_above

MAX_ROUNDS = 3
NOT_READABLE = "This change does not open on this device"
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


def _form(row: dict, keys: "SendKeys") -> tuple:
    """What a request says of an unsent row: sent again as this, it gets the same answer. With the key it goes
    out under now: a pull that brings another one changes nothing in the row itself."""
    return (row["id"], row["version"], row_payload_hash(row["encrypted_meta"], row["encrypted_data"]),
            row["parent"], row["is_deleted"], row["base_version"], row["base_hash"], keys.now(row))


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
        keys = SendKeys(self._db, self._dek_mgr, confirmed_team(self._db))
        return any(
            not row["asked"] and (
                # A copy only this pull showed, and no log takes: the change goes above it (_goes_above).
                refused_server_copy(self._db, row["id"], refused.get(row["id"]) or {})
                or self._same_as_a_refused_delete(row)
                or (row["id"] in refused or row["id"] in self._waits and pulled.get("pulled"))
                and _form(row, keys) not in self._tried)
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
        waits = {i: why for i, why in self._waits.items() if i in unsent and not unsent[i]["asked"]}
        settled |= {c["id"] for c in asked} | waits.keys()  # refused in a round before, and it waits now
        resp["conflicts"] = [c for c in resp.get("conflicts") or [] if c.get("id") not in settled] + asked
        resp.pop("reseal_waits", None)
        if waits:
            resp["reseal_waits"] = waits
        if resp.get("accepted") or resp["conflicts"] or waits:
            resp.pop("message", None)

    def _judged(self, keys: "SendKeys") -> Iterator[tuple[dict, Optional[OwnText], Union[tuple, Exception, None]]]:
        """Every unsent edit that carries something typed and has no open question: (its row, what it says,
        (id, key) it goes out under). For the key: None for a delete that carries the copy it was made on
        (sync_collect._carries), or why the edit stays here. What a waiting re-key names is not judged."""
        for row in unsent_rows(self._db).values():
            if row["asked"] or row["id"] in keys.in_batch:
                continue
            carries, mine = typed(self._dek_mgr, row["id"])
            if not carries:
                continue
            if carried_by_delete(self._db, row) is not None:
                yield row, mine, None
                continue
            try:
                key = keys.of(row)
                if mine is None:  # no kept key opens it: the usual way does, or whoever has its key is named
                    lies, dek = keys.opened(header_key(row["encrypted_meta"]))
                    mine = OwnText(lies, dek, open_row(row["id"], unsent_row(self._db, row["id"]), dek))
            except NOT_OPENED as exc:
                key = exc
            yield row, mine, key

    def _why_it_waits(self, row: dict, exc: Exception, key_waits: Optional[dict] = None) -> str:
        if isinstance(exc, KeyUnavailable):
            if key_waits is not None:
                key_wait.add(key_waits, exc, row["id"])
            return key_wait.wait_of(exc, self._user_id, "This change")["message"]
        if isinstance(exc, OtherReaders):
            return str(exc)
        return f"Folder {row['parent']} has a key this device cannot use now; the change waits. Sync again. ({exc})"

    def _name_waits(self, key_waits: dict) -> None:
        """After a pull: which unsent edits wait, and for what; nothing is sealed."""
        for row, _mine, key in self._judged(SendKeys(self._db, self._dek_mgr, confirmed_team(self._db))):
            self._reseal_waits.pop(row["id"], None)
            if isinstance(key, Exception):
                self._reseal_waits[row["id"]] = self._why_it_waits(row, key, key_waits)

    def _to_send(self, waits: dict, only: Optional[Callable[[dict], bool]] = None) -> list[dict]:
        """The objects this round sends (package 3.2, section 4). Here alone an
        edit that carries something typed gets the key its folder has now, a
        number and, collected, a signature; what waits or has an open question
        stays and is named. ``waits``: what the re-seal left behind (id ->
        why). What a waiting re-key names goes with it as ever.

        ``only``: the team log is refused, and the caller sends nothing but the
        rows this says yes to; the others are returned as they lie."""
        db, self._waits = self._db, dict(waits)
        keys = SendKeys(db, self._dek_mgr, local_team_state(db) if only is None else confirmed_team(db), only is not None)
        with db.transaction(immediate=True), log_read_once(db):
            leave_the_queue(db)
            for row, mine, key in self._judged(keys):
                self._waits.pop(row["id"], None)
                if isinstance(key, Exception):
                    self._waits[row["id"]] = self._why_it_waits(row, key)
                else:
                    self._made_ready(row, mine, key)
            rows = unsent_rows(db)
            loose = keys.in_batch - waits.keys() | {i for i, row in rows.items() if only is not None and not only(row)}
            going = {i: (row["version"], self._carried_hash(row)) for i, row in rows.items()
                     if i in loose or i not in self._waits and not row["asked"]}
            self._tried |= {_form(rows[i], keys) for i in going}
        # What was typed since then has another number: it waits for the next round.
        objects = [obj for obj in self._collect_dirty_objects() if obj["object_type"] not in ("node", "entry")
                   or obj["id"] in loose or going.get(obj["id"]) == (obj["version"], obj["payload_hash"])]
        return self._without_what_stays(objects, rows)

    def _same_as_a_refused_delete(self, row: dict) -> bool:
        """This delete has the number and the text of somebody else's, which the pulls refused: the server
        says "already there" and means that one. (An edit's bytes are nobody else's.)"""
        return bool(row["is_deleted"]) and refused_server_copy(self._db, row["id"], {
            "server_version": row["version"], "server_payload_hash": self._carried_hash(row)})

    def _made_ready(self, row: dict, mine: Optional[OwnText], key: Optional[tuple]) -> None:
        """Number and key of an edit that goes out. As it lies when both hold; else the whole opened content is
        sealed again above its base and every number it was ever sent under. In the caller's transaction."""
        object_id, sent, deleted = row["id"], row["sent"] or 0, row["is_deleted"]
        number, lies = row["version"], header_key(row["encrypted_meta"])
        key_id, dek = key or (lies, None)
        if self._same_as_a_refused_delete(row):
            self._set_base(object_id, number, self._carried_hash(row))
            number = queued_base.number_above_all(self._db, object_id)
        elif not (number > max(row["base_version"] or 0, sent) or number == sent > (row["base_version"] or 0)
                and self._own_sent_version(object_id, sent, self._carried_hash(row))) or (
                key_id != lies):
            number = queued_base.number_above_all(self._db, object_id)
        if number == row["version"]:
            return
        self._push_cache.pop(object_id, None)
        columns = {"version": number}
        if key is None:  # a delete goes with the text the server has: the one kept here may stay shut
            try:
                dek = self._dek_mgr.unlock_dek(lies)
            except NOT_OPENED:
                pass
        if mine is not None and dek is not None:
            for kind, plain in mine.text.items():
                columns["encrypted_data" if kind == BlobKind.ENTRY_DATA else "encrypted_meta"] = encrypt(
                    plaintext=plain, dek=dek, dek_id=ulid_to_bytes(key_id), object_id=ulid_to_bytes(object_id),
                    version=number - (1 if deleted else 0), blob_kind=kind)
        self._db.execute(
            f"UPDATE {'nodes' if row['type'] == 'node' else 'entries'} SET {', '.join(f'{c} = ?' for c in columns)} "
            "WHERE id = ?", (*columns.values(), object_id))
        if row["type"] == "entry" and key_id != lies:
            self._db.execute(
                "UPDATE entries SET dek_id = (SELECT d.id FROM deks d WHERE d.id = ? AND d.id <> "
                "(SELECT n.dek_id FROM nodes n WHERE n.id = entries.node_id)) WHERE id = ?", (key_id, object_id))

    def _without_what_stays(self, objects: list[dict], rows: dict[str, dict]) -> list[dict]:
        """What lies in a new folder that stays here stays too, and so does that folder's key."""
        going = {obj["id"] for obj in objects}
        stays = {i for i, row in rows.items() if row["type"] == "node" and not row["base_version"] and i not in going}
        while stays:
            left = {obj["id"] for obj in objects if obj["object_type"] in ("node", "entry") and obj["parent_ref"] in stays}
            for object_id in left:
                self._waits[object_id] = "The folder it is in is not sent yet, and it waits for it."
            keys = {r["id"] for r in self._db.fetchall("SELECT id, node_id FROM deks") if r["node_id"] in stays}
            objects = [obj for obj in objects if obj["id"] not in left | keys and not (
                obj["object_type"] == "envelope" and obj["parent_ref"] in keys)]
            stays = {i for i in left if rows[i]["type"] == "node" and not rows[i]["base_version"]}
        return objects


class SendKeys:
    """The key an unsent edit goes out under (package 3.2, section 4, steps 3 and 4).

    The key in its header says for whom it was typed: a key the team log names
    for that shared folder, any other for this account alone. It goes out only
    where the folder it lies in now is of that same area (OtherReaders else),
    and under the key that folder has now. Whatever fails on the way to that
    key means that the edit waits: NOT_OPENED is raised, never the old key
    given. ``refused``: the log is not to be trusted now (and no key of a
    shared folder opens)."""

    def __init__(self, db, dek_mgr, team, refused: bool = False) -> None:
        batch = pending_states.rekey_batch(db)
        self.db, self.dek_mgr, self.team, self.refused = db, dek_mgr, team, refused
        self.in_batch = set(batch.get("object_ids") or [])
        # The log as it is once this device's own waiting re-key has landed.
        self.replaced = batch.get("dek_map") or {}
        self.made = {new: old for old, new in self.replaced.items()}

    def opened(self, key_id: str) -> tuple[str, bytearray]:
        try:
            return key_id, self.dek_mgr.unlock_dek(key_id)
        except NOT_OPENED as exc:
            if key_wait.holders_of(self.team, key_id) and not isinstance(exc, KeyUnavailable):
                raise KeyUnavailable(key_id, self.team) from exc
            raise

    def of(self, row: dict) -> tuple[str, bytearray]:
        lies = header_key(row["encrypted_meta"])
        if lies is None:
            raise CryptoError(NOT_READABLE)
        named = None if self.team is None else self.team.dek_index.get(self.made.get(lies, lies))
        # A folder's name is sealed with the key of the folder above it, or with its own.
        folder = row["id"] if named and named[0] == row["id"] else row["parent"] or row["id"]
        if (named[0] if named else None) != team_folder_at_or_above(self.db, self.team, folder):
            raise OtherReaders(SEALED_FOR_OTHERS)
        if named:
            current = teamlog.current_key(self.team, named[0])
            return self.opened(self.replaced.get(current, current))
        return self.opened(self._private(lies, folder))

    def now(self, row: dict) -> Optional[str]:
        """Which key ``of`` gives; None while the edit waits."""
        try:
            return self.of(row)[0]
        except NOT_OPENED:
            return None

    def _private(self, lies: str, folder: str) -> str:
        """The key the folder it lies in has now; an item with a key of its own (tier 2) keeps that."""
        if self.db.fetchone("SELECT 1 FROM deks WHERE id = ? AND scope = 'tier2'", (lies,)):
            return lies
        current = self.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))
        if current is None or self.team is not None and self.made.get(current["dek_id"], current["dek_id"]) in self.team.dek_index:
            raise KeyError(f"Folder {folder} has no key of this account here")
        if self.refused and current["dek_id"] != lies:
            raise KeyError(f"Folder {folder} has another key, and the team log is not confirmed")
        return current["dek_id"]
