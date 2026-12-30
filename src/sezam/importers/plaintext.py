"""Plain text, in the two ways people write their passwords down.

A line for each entry::

    mail:me@example.com:secret123

(a line that starts with # is a comment there), or a name with its fields below it, up to an empty line::

    SSH server
    host: 192.168.1.1
    password: p4ssw0rd
"""

from __future__ import annotations

import re
from pathlib import Path

from .items import item

_SECRET = ("password", "secret", "key", "token", "pin", "private")  # a field with one of these in its name


def read_plaintext(source):
    for block in re.split(r"\n\s*\n", Path(source).read_text(encoding="utf-8-sig")):
        lines = [line.strip() for line in block.splitlines() if line.strip()]
        entries = [line for line in lines if not line.startswith("#")]
        # Fields have a space after the colon. A first line with two colons is no name: it is an entry in one line.
        if any(": " in line for line in entries[1:]) and entries[0].count(":") < 2:
            lines.remove(entries[0])
            fields = [line.partition(":") if ":" in line else ("notes", "", line) for line in lines]
            yield item((), entries[0].rstrip(":"), [
                (key.strip(), value.strip(), any(word in key.lower() for word in _SECRET)) for key, _, value in fields])
            continue
        for line in entries:
            name, *login = (part.strip() for part in line.split(":", 2))
            yield item((), name, [(key, value, key == "password") for key, value in zip(
                ("username", "password"), login) if value])
