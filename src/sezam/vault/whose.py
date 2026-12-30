"""Whose is a folder or an item whose name does not open here?

A list never leaves out without a word what is this account's (SPEC G4), and
it gives no line to what is somebody else's alone. Every device holds
everybody's rows, so each row that does not open is asked. What answers is the
key its name is sealed with: its writer chose it, for himself or for a shared
folder. Not the folder the row hangs in here, nor the key noted for it here. A
folder a colleague took home stays here where it was while a change of mine to
it waits. What he then puts into it, for himself, hangs in it here too and took
that folder's key.
"""

from __future__ import annotations

from functools import cache, cached_property
from typing import Optional

from .. import teamlog
from . import outbox
from .misplaced import header_key
from .own_text import NOT_OPENED
from .reseal_plan import confirmed_team
from .sync_common import REATTACHED_META

HIS, THE_TEAMS, ANOTHERS, NOBODY_KNOWS = "his", "the team's", "another's", "nobody knows"  # whose a key is


class Whose:
    """Made for one look at the vault: a list asks the same for every row."""

    def __init__(self, db, dek_mgr):
        self._db, self._dek_mgr = db, dek_mgr
        self._key = cache(self._whose_key)

    @cached_property
    def _team(self):
        return confirmed_team(self._db)

    @cached_property
    def _strangers(self) -> set[str]:
        return set(self._db.get_meta_json("foreign_dek_ids") or [])

    @cached_property
    def mine(self) -> set[str]:
        """Folders of this account's also while their key is not here: the team
        log lets it read them, or it made or changed them or something in them
        and has not sent it. Whoever waited for the new key of a shared folder
        saw it vanish."""
        team, me = self._team, self._db.get_meta("user_id")
        return {row["folder"] for row in self._db.fetchall(
            "SELECT id, encrypted_meta, node_id AS place, node_id AS folder FROM entries t "
            f"WHERE is_deleted = 0 AND {outbox.queued('t')} UNION ALL "
            "SELECT id, encrypted_meta, parent_id, id FROM nodes t "
            f"WHERE is_deleted = 0 AND {outbox.queued('t')}") if not self.anothers_alone(row, row["place"])
        } | {folder for folder in (team.folders if team is not None else ()) if me in teamlog.readers(team, folder)}

    def _whose_key(self, key: Optional[str]) -> str:
        if key is None:
            return NOBODY_KNOWS
        try:
            self._dek_mgr.unlock_dek(key)
            return HIS
        except NOT_OPENED:
            pass
        named = self._team is not None and key in self._team.dek_index
        if key in self._strangers:
            return THE_TEAMS if named or self._team is None else ANOTHERS
        if self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (key,)):
            return HIS  # and nothing here opens it
        return THE_TEAMS if named else NOBODY_KNOWS

    def _opens_by_itself(self, folder_id: str) -> bool:
        """A folder with a key of its own that opens here is his: what is in it opens."""
        own = self._db.fetchone(
            "SELECT d.id FROM nodes n JOIN deks d ON d.id = n.dek_id AND d.node_id = n.id WHERE n.id = ?", (folder_id,))
        return own is not None and self._key(own["id"]) == HIS

    def anothers_alone(self, row, folder_id: Optional[str]) -> bool:
        """Whether nothing is to be said of ``row``, a folder or item in
        ``folder_id`` whose name does not open here: it is somebody else's.

        ============================ ===================== =====================
        its name is sealed with      in a folder he sees   in his root
        ============================ ===================== =====================
        a key of his                 his                   his
        a key of the team            his: he sees the      somebody else's: a
                                     folder it is in       pull hung it there
        a key of somebody else's     somebody else's       somebody else's
        a key that is not here, or   his                   his, but not what a
        nobody can tell which one                          pull hung there
        ============================ ===================== =====================

        A folder with a key of its own that opens here is his, whatever its
        name says: who is admin after somebody else reads what that one shared
        out of his private folder, and its name lies under that one's own key.

        While the log of the team is refused, nobody can tell a key of the
        team from one of somebody else's: then it counts as the team's.
        """
        whose, in_root = self._key(header_key(row["encrypted_meta"])), folder_id == self._db.get_meta("root_node_id")
        if whose == NOBODY_KNOWS:  # damaged, or the server left the key out
            alone = in_root and row["id"] in (self._db.get_meta_json(REATTACHED_META) or {})
        else:
            alone = whose == ANOTHERS or whose == THE_TEAMS and in_root
        return alone and not self._opens_by_itself(row["id"])
