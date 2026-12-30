"""What a reader of a file gives, one for each entry. Every text somebody typed is in it or named in ``not_taken``: the
person deletes his old program afterwards."""

from __future__ import annotations

NOTES_OF_A_FOLDER = "Notes of this folder"  # an entry for what other programs write on a folder: Sezam's have no text


def item(folder, name, fields, tier: int | None = None, tags=None, not_taken: str = "") -> dict:
    """``folder``: the names of the folders from the top down. ``fields``: (key, value, sensitive) and, for a seed
    of one-time codes, "totp". ``not_taken``: what else belongs to the entry in the file and has no place in Sezam."""
    return {
        "folder": tuple(part for part in folder if part), "name": str(name or "Untitled"), "tier": tier,
        "tags": tags, "not_taken": not_taken,
        "fields": [{"key": str(key or "field"), "value": "" if value is None else str(value),
                    "sensitive": bool(sensitive), "sort_order": order, "field_type": (*kind, None)[0]}
                   for order, (key, value, sensitive, *kind) in enumerate(fields)],
    }


def old(before, now) -> list[tuple]:
    """Fields for what an entry had before and has no more. ``before`` and ``now``: (key, value)."""
    return [(f"old {key}", value, True) for key, value in dict.fromkeys(before) if value and (key, value) not in now]
