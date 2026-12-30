"""Import: a reader for each format turns a file into items, and one function puts them into the vault.

The promise, whatever the format: after an import each item of the file is in the vault with the text the file
has, or it is named, with the reason and what the person can do. Which is which:

- The file as a whole cannot be trusted (no such format, a damaged row, half a file): nothing is written.
- The vault refuses one item (into_vault.REFUSALS): it is named, the others go in.
- Anything else (the disk is full, the vault was locked meanwhile): the import stops there and says so.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field

from ..vault.snapshots import SnapshotError, take_snapshot
from .bitwarden import read_bitwarden
from .csv_import import read_csv
from .into_vault import Import
from .keepass import read_keepass
from .onepassword import read_1password
from .plaintext import read_plaintext

READERS = {"csv": read_csv, "keepass": read_keepass, "bitwarden": read_bitwarden, "1password": read_1password,
           "plaintext": read_plaintext}
CONFLICTS = ("skip", "overwrite", "duplicate")  # what happens to an item whose name is there with another text


class ImportStopped(ValueError):
    """The import did not get to the end of the file. The message says what went in."""


@dataclass
class Report:
    imported: int = 0  # items written into the vault
    there: int = 0  # items the vault has already, with the same text
    shared: list[str] = field(default_factory=list)  # of the imported: what others read now
    own: list[str] = field(default_factory=list)  # of the imported: the new places of what may not go where it was
    left_out: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))  # the reason -> the items

    def __str__(self) -> str:
        """What the command and the window tell the person."""
        lines = [f"Imported {self.imported} entries."]
        if self.there:
            lines.append(f"In the vault already, with the same text: {self.there}.")
        if self.shared:
            lines += ["Others can read these now, because the folder is a shared one:",
                      *(f"  {name}" for name in self.shared)]
        if self.own:
            lines += ["Now in a folder of your own, for you alone, because the place it had does not take it from you, or "
                      "the file does not say which of two shared folders it was in:", *(f"  {name}" for name in self.own)]
        if self.left_out:
            lines.append(f"NOT IMPORTED: {sum(map(len, self.left_out.values()))}. Keep the file, it may be the only "
                         "place that still has:")
            for why, names in self.left_out.items():
                lines += [*(f"  {name}" for name in names), f"    {why}"]
        return "\n".join(lines)


def read_items(form: str, source, *password: str) -> list[dict]:
    """The items of a file (items.item). Whatever is wrong with the file is said here, before anything is written.
    ``password``: a KeePass database has one."""
    try:
        items = list(READERS[form](source, *password))
        json.dumps(items, ensure_ascii=False).encode("utf-8")  # half a character is no text
    except UnicodeError as exc:
        raise ImportStopped(f"Nothing was imported: {source} is not saved as UTF-8 text.") from exc
    except Exception as exc:
        raise ImportStopped(
            f"Nothing was imported: {source} cannot be read as {form}. {str(exc) or type(exc).__name__}") from exc
    return items


def import_items(vault, items: list[dict], tier: int | None = None, conflict_mode: str = "skip") -> Report:
    """Put ``items`` into the vault. ``tier``: for those the file gives none. It never opens to an AI agent what the
    vault has closed."""
    report = Report()
    try:
        take_snapshot(vault.db, "import")
        run = Import(vault, conflict_mode, report, tier)
        # By its class, so that tests/test_authority_map.py finds the way from the command to Vault.create_entry.
        Import.put_all(run, items)
    except SnapshotError as exc:
        raise ImportStopped(f"Nothing was imported: {exc}") from exc
    except Exception as exc:
        raise ImportStopped(
            f"The import stopped: {str(exc) or type(exc).__name__}\n{report}\nThe rest of the file did not go in. Import "
            "the file again to go on: what went in is not taken twice. The vault as it was before the import is kept "
            "as a snapshot ('sezam snapshot list').") from exc
    return report
