"""1Password .1pux: a ZIP archive with the entries in export.data (support.1password.com/1pux-format)."""

from __future__ import annotations

import json
import zipfile

from .items import NOTES_OF_A_FOLDER, item, old

_SECRET = ("concealed", "totp", "creditCardNumber", "sshKey")  # kinds of a field's value


def read_1password(source):
    with zipfile.ZipFile(source) as archive:
        data = json.loads(archive.read("export.data"))
    for account in data["accounts"]:
        for vault in account.get("vaults") or []:
            about = vault.get("attrs") or {}
            if about.get("desc"):
                yield item([about.get("name")], NOTES_OF_A_FOLDER, [("notes", about["desc"], False)])
            for entry in vault.get("items") or []:
                if not entry.get("trashed"):
                    yield _entry(about.get("name"), entry.get("item") or entry)


def _entry(vault_name, entry: dict) -> dict:
    overview, details = entry.get("overview") or {}, entry.get("details") or {}
    fields = [(field.get("designation") or field.get("name"), field.get("value"),
               "password" == field.get("designation") or field.get("fieldType") == "P")
              for field in details.get("loginFields") or []]
    fields.append(("password", details.get("password"), True))
    document = details.get("documentAttributes") or (entry.get("file") or {}).get("attrs")
    files = [document.get("fileName") or "without a name"] if document else []
    for section in details.get("sections") or []:
        for field in section.get("fields") or []:
            title, value = field.get("title") or field.get("id") or "field", field.get("value")
            kind = next(iter(value), "") if isinstance(value, dict) else ""
            if kind == "file":
                name = value["file"].get("fileName") or "without a name"
                files.append(name if name == title else f"{name} ({title})")
                continue
            if section.get("title"):  # two sections may have a field of one name
                title = f"{section['title']}: {title}"
            fields += [(key, text, kind in _SECRET, *(["totp"] if kind == "totp" else []))
                       for key, text in _texts(title, value)]
    urls = [(url.get("label"), url.get("url")) for url in overview.get("urls") or []]
    if overview.get("url") not in [url for _label, url in urls]:
        urls.append((None, overview.get("url")))
    # "website" is the label 1Password gives an address by itself.
    fields += [("url" if label in (None, "", "website") else f"url {label}", url, False) for label, url in urls]
    fields.append(("notes", details.get("notesPlain"), False))
    fields += old([("password", past.get("value")) for past in details.get("passwordHistory") or []],
                  [(key, value) for key, value, *_ in fields])
    return item([vault_name], overview.get("title"), [field for field in fields if field[1]], tags=overview.get("tags"),
                not_taken=" ".join(f"Its file {name} stays in 1Password only: Sezam keeps no files." for name in files))


def _texts(title: str, value):
    """(key, text) of a field. 1Password writes {kind: value}. An address, an e-mail and an SSH key have parts."""
    if isinstance(value, dict):
        parts = {part: inner for part, inner in value.items() if inner}
        for part, inner in parts.items():
            yield from _texts(title if len(parts) == 1 else f"{title} {part}", inner)
    elif value:
        yield title, value
