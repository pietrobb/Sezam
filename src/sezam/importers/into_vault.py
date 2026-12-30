"""Where each item of a file goes in the vault: one rule for every format.

An item that is in its place with the same text stays as it is. Any other goes to its place. Where that place takes
nothing from the person (he only reads the shared folder, or a colleague made the item) his copy may be the last one
he has: it goes into a folder of his own, OWN, below the same path, and the report says so. So what a member still
reads in a shared folder is never copied.
"""

from __future__ import annotations

from functools import cache

from .. import teamlog
from ..mcp.approval import ApprovalManager
from ..mcp.broker import MCPBroker
from ..vault.crud import NoWriteAccess, Refused, _sealed_folder_name
from ..vault.own_text import NOT_OPENED
from ..vault.personal_root import PREJOIN_ROOT_NAME as OWN, is_personal_root
from ..vault.reseal_plan import confirmed_team
from ..vault.sync_limits import SyncUnitTooLarge
from ..vault.team_log_state import CONFIRMED_GENESIS_META, TeamLogMismatch

# What the vault says about one folder or item before it writes anything of it. Any other error ends the import.
REFUSALS = (Refused, SyncUnitTooLarge, TeamLogMismatch)


def _text(fields: list[dict]) -> list[tuple[str, str]]:
    """The keys and values: what is lost with an entry. A file of another program has them in another order, leaves
    out the empty ones and calls a seed of one-time codes "totp"."""
    return sorted((f["key"].lower().replace("totp_secret", "totp"), f["value"]) for f in fields if f["value"])


class Import:
    """One import. What it asks about a folder or an entry of the vault it asks once."""

    def __init__(self, vault, conflict_mode: str, report):
        self.vault, self.mode, self.report = vault, conflict_mode, report
        self.root = vault.db.get_meta("root_node_id")
        self.team = confirmed_team(vault.db)
        self.member = vault.db.get_meta(CONFIRMED_GENESIS_META) is not None and (
            self.team is None or not teamlog.is_admin(self.team, vault.db.get_meta("user_id")))
        self.folders: dict[str, dict[str, list]] = {}  # folder -> name -> (name, id) of the folders in it
        self.entries: dict[str, dict[str, list]] = {}  # folder -> name -> the entries in it
        self.taken: set[str] = set()  # the entries an item of the file has taken
        self.why_closed, self.shared = cache(vault.why_closed), cache(vault.takes_no_tier2)
        self.his_alone = cache(vault._all_personal)
        self.hidden_from_ai = MCPBroker(vault, ApprovalManager()).hidden_for_export()
        self.text = cache(self._text_of)
        # OWN is what the program calls the top folder of a vault whose owner joins a team.
        self.own = next((folder for folder in self.at(self.root, (OWN,)) if is_personal_root(
            vault.db, vault.dek_mgr, folder)), None)

    def put_all(self, items: list[dict]) -> None:
        # First what is there: of two entries with one name an item takes the one with its text.
        for item in [item for item in items if not self.is_there(self.root, item)]:
            try:
                try:
                    self.put(self.root, item)
                except NoWriteAccess:
                    self.own = self.own or self.new_folder(self.root, OWN)
                    if not self.is_there(self.own, item):
                        self.put(self.own, item)
                        self.report.own.append("/".join((OWN, *item["folder"], item["name"])))
            except REFUSALS as exc:
                if self.own is None or not self.is_there(self.own, item):
                    self.leave_out(item, str(exc))
        for item in items:
            if item["not_taken"]:
                self.leave_out(item, item["not_taken"])

    def leave_out(self, item: dict, why: str) -> None:
        self.report.left_out[why].append("/".join((*item["folder"], item["name"])))

    def is_there(self, top: str, item: dict) -> bool:
        for entry in self.namesakes(top, item):
            if self.same(entry, item) and (
                    self.mode != "overwrite" or self.tier_in(entry["node_id"], item) in (None, entry["tier"])):
                self.taken.add(entry["id"])
                self.report.there += 1
                return True
        return False

    def put(self, top: str, item: dict) -> None:
        text = {"name": item["name"], "fields": item["fields"], "tags": item["tags"]}
        namesakes = self.namesakes(top, item) if self.mode != "duplicate" else []
        if not namesakes:
            folder = self.folder(top, item["folder"])
            tier = self.tier_in(folder, item)
            # The server refuses a member's tier-2 item outside a folder of his own on every push, and a new folder
            # with it. Before his first sync the vault takes nothing on top.
            if self.member and (tier == 2 and not self.his_alone(folder) if self.team else folder == self.root):
                raise NoWriteAccess
            self.vault.create_entry(folder, tier=tier, **text)
        else:
            entry = min(namesakes, key=lambda entry: (not self.same(entry, item), entry["id"]))
            self.taken.add(entry["id"])
            if self.mode == "skip":
                raise Refused("An entry of this name is there, but not with the same text. It was left as it is. Import "
                              "the file again with 'duplicate' to have both, or 'overwrite' to have only the file's.")
            try:
                self.vault.update_entry(entry["id"], tier=self.tier_in(entry["node_id"], item), **text)
            except NoWriteAccess:
                if not self.same(entry, item):
                    raise
                self.report.there += 1
                return
        self.report.imported += 1

    # ---- the vault as an import sees it ----

    def at(self, top: str, path: tuple) -> list[str]:
        """The folders at ``path`` below ``top``. Of several the one spelled the same comes first, then a private
        one: what the file has is not to reach colleagues by a name."""
        found = [top]
        for name in path:
            children = []
            for parent in found:
                if parent not in self.folders:
                    self.folders[parent] = {}
                    for child in self.vault.list_nodes(parent):
                        self.folders[parent].setdefault(child["name"].lower(), []).append((child["name"], child["id"]))
                children += self.folders[parent].get(name.lower(), ())
            if len(children) > 1:
                children.sort(key=lambda child: (child[0] != name, self.shared(child[1])))
            found = [folder for _name, folder in children]
        return found

    def folder(self, top: str, path: tuple) -> str:
        """The folder at ``path`` below ``top`` that new entries go into. What is missing of the path is made."""
        there = self.at(top, path)
        if not there:
            self.vault._require_within_depth(top, len(path))  # said before the first of its folders is made
            return self.new_folder(self.folder(top, path[:-1]), path[-1])
        if self.why_closed(there[0]):
            raise Refused(self.why_closed(there[0]))
        return there[0]

    def new_folder(self, parent: str, name: str) -> str:
        if not (self.member and parent == self.root):
            made = self.vault.create_node(name, parent)
        elif name.startswith(_sealed_folder_name("")[:-1]):
            raise NoWriteAccess  # the stand-in name of a shared folder he does not see any more
        else:
            made = self.vault.create_personal_folder(name)
        self.folders[made], self.entries[made] = {}, {}
        self.folders[parent].setdefault(name.lower(), []).append((name, made))
        return made

    def namesakes(self, top: str, item: dict) -> list[dict]:
        """The entries of the item's name in its place that no other item of the file has taken. One that does not
        open is none: nobody can say what it is, and the item may be the copy that brings its text back."""
        found = []
        for folder in self.at(top, item["folder"]):
            if folder not in self.entries:
                self.entries[folder] = {}
                for entry in self.vault.list_entries(folder):
                    self.entries[folder].setdefault(entry["name"].casefold(), []).append(entry)
            found += self.entries[folder].get(item["name"].casefold(), ())
        return [entry for entry in found if entry["id"] not in self.taken and self.text(entry["id"]) is not None]

    def same(self, entry: dict, item: dict) -> bool:
        return self.text(entry["id"]) == _text(item["fields"])

    def _text_of(self, entry_id: str):
        try:
            return _text(self.vault.read_entry(entry_id, audit=False)["fields"])
        except NOT_OPENED:
            return None

    def tier_in(self, folder: str, item: dict) -> int | None:
        """A member's file marks what lies in a shared folder as closed to an AI agent (tier 2). A shared folder
        takes no such item. When it closes what is in it anyway, the item needs no mark of its own."""
        return None if item["tier"] == 2 and self.shared(folder) and self.hidden_from_ai(folder) else item["tier"]
