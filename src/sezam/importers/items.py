"""What a reader of a file gives, one for each entry."""

from __future__ import annotations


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
