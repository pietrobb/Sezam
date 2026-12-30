"""CSV import for Sezam vault.

Spec 10.1 CSV format:
  folder,name,field_key,field_value,sensitive,tier
  servers/hetzner,SSH Access,host,192.168.1.1,false,0
  servers/hetzner,SSH Access,password,tajne123,true,0

Optional columns: ``entry`` (tells same-named entries apart) and
``field_type`` (e.g. ``totp``).
"""

from __future__ import annotations

import csv
from collections import defaultdict

from ..securefile import csv_unescape
from .items import item

_VALID_TIERS = {"0", "1", "2"}


def split_folder_path(path: str) -> list[str]:
    """Folder names of a CSV folder path (review 526419e N1).

    '/' separates folders; '\\/' and '\\\\' are a slash and a backslash inside a
    name. Any other backslash is literal, so older files read as before.
    """
    parts: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(path):
        char = path[i]
        if char == "\\" and i + 1 < len(path) and path[i + 1] in "/\\":
            current.append(path[i + 1])
            i += 2
            continue
        if char == "/":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    parts.append("".join(current))
    return [part for part in parts if part]


def join_folder_path(parts) -> str:
    """The inverse of split_folder_path."""
    return "/".join(part.replace("\\", "\\\\").replace("/", "\\/") for part in parts)


def read_csv(source) -> list[dict]:
    """Rows grouped into entries, in file order. A file with a row that cannot be right is not taken at all: half an
    entry would be worse than the line to repair.

    Rows of one (folder, name) form one entry. Two entries with the same
    name in one folder (lockout review M3) are told apart by the optional
    ``entry`` column that ``sezam export --format csv`` writes; without it,
    a field key that repeats starts the next entry of that name.
    """
    entries: dict[tuple, list[tuple]] = defaultdict(list)
    tiers: dict[tuple, int] = {}
    occurrence: dict[tuple, int] = defaultdict(int)
    csv.field_size_limit(2**31 - 1)  # the module's own limit is a note of 128 KiB; an entry may have 1 MiB

    with open(source, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        missing = [name for name in ("name", "field_key", "field_value") if name not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"Its first line does not name the columns {', '.join(missing)}, separated by commas.")
        has_entry_column = "entry" in reader.fieldnames
        for row in reader:
            repair = "Repair that line, or delete it, and import the file again."
            if None in row or None in row.values():
                raise ValueError(f"Line {reader.line_num}: it has more or fewer cells than the first line. {repair}")
            tier = (row.get("tier") or "").strip()
            if tier and tier not in _VALID_TIERS:
                # A typo must not silently drop a secret to tier 0/inherit,
                # nor create a tier nothing else understands.
                raise ValueError(f"Line {reader.line_num}: invalid tier, expected 0, 1 or 2. {repair}")
            if not (row["name"] or row["field_key"] or row["field_value"]):
                continue
            row = {column: csv_unescape(cell) for column, cell in row.items()}
            name, field_key = row["name"], row["field_key"]
            if not has_entry_column:  # written by hand: "folder, name, ..." with a space after the comma
                name, field_key = name.strip(), field_key.strip()

            folder = tuple(split_folder_path(row.get("folder", "")))
            if has_entry_column:
                key = (folder, name, row["entry"].strip())
            else:
                key = (folder, name, str(occurrence[(folder, name)]))
                if field_key and any(field[0] == field_key for field in entries.get(key, ())):
                    occurrence[(folder, name)] += 1
                    key = (folder, name, str(occurrence[(folder, name)]))
            fields = entries[key]  # a row without field_key is an entry without fields
            if field_key or row["field_value"]:
                sensitive = row.get("sensitive", "").lower() in ("true", "1", "yes")
                fields.append((field_key, row["field_value"], sensitive, row.get("field_type", "").strip() or None))
            if tier:
                tiers[key] = int(tier)

    return [item(key[0], key[1], fields, tier=tiers.get(key)) for key, fields in entries.items()]
