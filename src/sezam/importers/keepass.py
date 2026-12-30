"""KeePass .kdbx, read with pykeepass. Spec 10.1."""

from __future__ import annotations

from .items import NOTES_OF_A_FOLDER, item, old


def read_keepass(source, password: str = ""):
    try:
        from pykeepass import PyKeePass
        from pykeepass.exceptions import CredentialsError
    except ImportError as exc:
        raise ImportError("A KeePass file needs pykeepass: pip install pykeepass") from exc

    try:
        database = PyKeePass(str(source), password=password)
    except CredentialsError as exc:
        raise ValueError("The KeePass master password is wrong, or the database needs a key file as well: Sezam cannot "
                         "read those.") from exc
    # pykeepass asks for each field by its name and fails at a double quote in one, also in an earlier version of an
    # entry, where nobody can rename the field.
    for name in database.tree.iterfind(".//String/Key"):
        name.text = (name.text or "").replace('"', "\N{RIGHT DOUBLE QUOTATION MARK}")
    return keepass_items(database)


def keepass_items(database):
    recycle_bin = getattr(database, "recyclebin_group", None)
    for group in database.groups:
        if group.notes and not _in_group(group, recycle_bin):
            yield item(_group_path(group), NOTES_OF_A_FOLDER, [("notes", group.notes, False)])
    for entry in database.entries:
        # Deleted entries live on in the recycle bin; they are not live data.
        if _in_group(entry.group, recycle_bin):
            continue
        custom = dict(entry.custom_properties or {})
        fields = [("username", entry.username, False), ("password", entry.password, True), ("url", entry.url, False),
                  ("notes", entry.notes, False), ("totp_secret", _extract_totp(entry, custom), True, "totp")]
        # KeePass keeps the whole entry as it was before each change. The latest comes first.
        history = entry.history[::-1]
        files = dict.fromkeys(file.filename for version in (entry, *history) for file in database.find_attachments(
            element=version, filename=".*", regex=True, recursive=False, history=True))
        yield item(
            _group_path(entry.group), entry.title,
            [field for field in fields if field[1]] + [(key, value, True) for key, value in custom.items()]
            + old([text for version in history for text in _texts(version)], _texts(entry)),
            tags=getattr(entry, "tags", None),
            not_taken=f"Its files ({', '.join(files)}) stay in KeePass only: Sezam keeps no files." if files else "")


def _texts(version) -> list[tuple]:
    """(key, text) of everything one version of an entry says, as KeePass has it."""
    return [("name", version.title), ("username", version.username), ("password", version.password), ("url", version.url),
            ("notes", version.notes), ("totp_secret", version.otp), *(version.custom_properties or {}).items()]


def _in_group(group, ancestor) -> bool:
    current = group
    while current is not None:
        if current is ancestor or (
            getattr(current, "uuid", None) is not None
            and getattr(current, "uuid", None) == getattr(ancestor, "uuid", None)
        ):
            return True
        current = current.parentgroup
    return False


_TIMEOTP_PREFIX = "TimeOtp-"
_LEGACY_TOTP_KEYS = ("totp", "otp", "totp_secret", "TOTP Seed")


def _extract_totp(entry, custom: dict) -> str | None:
    """TOTP of a KeePass entry as a raw base32 seed or otpauth:// URI.

    Pops the consumed keys from ``custom``. pykeepass reserves the KeePassXC
    ``otp`` string (otpauth URI), so it never shows up in custom_properties;
    KeePass 2.47+ stores its native TOTP as ``TimeOtp-*`` strings.
    """
    otp = getattr(entry, "otp", None)
    if otp:
        return otp

    for key in list(custom):
        if key.lower() in {k.lower() for k in _LEGACY_TOTP_KEYS}:
            value = custom.pop(key)
            if value:
                return value

    native = {k[len(_TIMEOTP_PREFIX):]: v for k, v in custom.items() if k.startswith(_TIMEOTP_PREFIX)}
    try:
        secret = _native_secret_base32(native)
    except ValueError:
        return None  # no seed: what is there stays among the custom fields
    if not secret:
        return None
    for key in native:
        del custom[_TIMEOTP_PREFIX + key]
    from urllib.parse import quote, urlencode

    params = {"secret": secret}
    if native.get("Period"):
        params["period"] = native["Period"]
    if native.get("Length"):
        params["digits"] = native["Length"]
    # KeePass writes HMAC-SHA-1 / HMAC-SHA-256 / HMAC-SHA-512.
    algorithm = (native.get("Algorithm") or "").upper().replace("HMAC-", "").replace("-", "")
    if algorithm:
        params["algorithm"] = algorithm
    label = quote(entry.title or "Sezam", safe="")
    return f"otpauth://totp/{label}?{urlencode(params)}"


def _native_secret_base32(native: dict) -> str | None:
    """KeePass stores the seed as exactly one of four encodings."""
    import base64

    if native.get("Secret-Base32"):
        return native["Secret-Base32"].replace(" ", "").upper().rstrip("=")
    if native.get("Secret-Hex"):
        raw = bytes.fromhex(native["Secret-Hex"].replace(" ", ""))
    elif native.get("Secret-Base64"):
        raw = base64.b64decode(native["Secret-Base64"])
    elif native.get("Secret"):
        raw = native["Secret"].encode("utf-8")
    else:
        return None
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _group_path(group) -> list[str]:
    """The names of the groups from the top down, less the database's own top group when it has no name of its own."""
    parts = []
    while group is not None:
        if group.name and (group.parentgroup is not None or group.name.lower() != "root"):
            parts.insert(0, group.name)
        group = group.parentgroup
    return parts
