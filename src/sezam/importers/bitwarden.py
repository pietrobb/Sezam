"""Bitwarden JSON (.json, not the encrypted one). Spec 10.1.

A '/' in a folder's name nests folders, as in Bitwarden. '\\/' is a slash in a name, as Sezam exports it.
"""

from __future__ import annotations

import json

from .csv_import import split_folder_path
from .items import item, old


def read_bitwarden(source):
    """Bitwarden writes null for what is absent, so each lookup falls back on ``or``, not on a default of ``get``."""
    with open(source, encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict) or "items" not in data or data.get("encrypted"):
        raise ValueError("Export it from Bitwarden once more, with the file format .json and not .json (Encrypted).")
    # The file of an organization has collections in place of folders.
    names = {folder.get("id"): folder.get("name") for part in ("folders", "collections") for folder in data.get(part) or []}
    for entry in data["items"] or []:
        login = entry.get("login") or {}
        places = [names.get(place) for place in (entry.get("folderId"), *(entry.get("collectionIds") or []))]
        folder, *more = list(filter(None, places)) or [""]
        fields = [("username", login.get("username"), False), ("password", login.get("password"), True),
                  *(("url", (uri or {}).get("uri"), False) for uri in login.get("uris") or []),
                  ("totp_secret", login.get("totp"), True, "totp"), ("notes", entry.get("notes"), False),
                  *(("also in", name, False) for name in more)]
        # A card, an identity, an SSH key: what the item is lies in an object of its own, like the login.
        fields += [(key, value, True) for part in entry.values() if isinstance(part, dict) and part is not login
                   for key, value in part.items()]
        custom = [(field.get("name"), field.get("value"), field.get("type") == 1) for field in entry.get("fields") or []]
        past = [("password", past.get("password")) for past in entry.get("passwordHistory") or []]
        yield item(
            split_folder_path(folder), entry.get("name"),
            [field for field in fields if field[1]] + custom + old(past, [("password", login.get("password"))]),
            not_taken="Its passkey stays in Bitwarden only: Sezam keeps none." if login.get("fido2Credentials") else "")
