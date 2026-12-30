"""1Password .1pux: a ZIP archive with the entries in export.data (support.1password.com/1pux-format)."""

from __future__ import annotations

import json
import zipfile

from .items import item

_SECRET = ("concealed", "totp", "creditCardNumber", "sshKey")  # kinds of a field's value


def read_1password(source):
    with zipfile.ZipFile(source) as archive:
        data = json.loads(archive.read("export.data"))
    for account in data["accounts"]:
        for vault in account.get("vaults") or []:
            for entry in vault.get("items") or []:
                if not entry.get("trashed"):
                    yield _entry((vault.get("attrs") or {}).get("name"), entry.get("item") or entry)


def _entry(vault_name, entry: dict) -> dict:
    overview, details = entry.get("overview") or {}, entry.get("details") or {}
    fields = [(field.get("designation") or field.get("name"), field.get("value"),
               "password" == field.get("designation") or field.get("fieldType") == "P")
              for field in details.get("loginFields") or []]
    fields.append(("password", details.get("password"), True))
    for section in details.get("sections") or []:
        for field in section.get("fields") or []:
            value = field.get("value")
            kind = next(iter(value), "") if isinstance(value, dict) else ""
            fields += [(key, text, kind in _SECRET, *(["totp"] if kind == "totp" else []))
                       for key, text in _texts(field.get("title") or field.get("id") or "field", value)]
    fields += [("url", url.get("url"), False) for url in overview.get("urls") or []]
    fields.append(("notes", details.get("notesPlain"), False))
    file = (details.get("documentAttributes") or (entry.get("file") or {}).get("attrs") or {}).get("fileName")
    return item([vault_name], overview.get("title"), [field for field in fields if field[1]], tags=overview.get("tags"),
                not_taken=f"Its file {file} stays in 1Password only: Sezam keeps no files." if file else "")


def _texts(title: str, value):
    """(key, text) of a field. 1Password writes {kind: value}. An address, an e-mail and an SSH key have parts."""
    if isinstance(value, dict):
        parts = {part: inner for part, inner in value.items() if inner}
        for part, inner in parts.items():
            yield from _texts(title if len(parts) == 1 else f"{title} {part}", inner)
    elif value:
        yield title, value
