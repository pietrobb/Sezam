"""What changed in the team, readable, in a file beside the backups.

``team-changes.log``: one line for each record of the team log, and one when an
account comes or its password or keys change. Lines are only ever added, also
when the database goes back to an older state, so after a restore the file
still knows what the database has lost: who was removed since the backup.

A line is a time, a sentence for people and JSON. For a record
the JSON is the signed record itself. Anybody who may write to the directory
can write any sentence there; he can invent or change no record, only take away
the last ones. So what reads this file (the restore's list, the later "new
start") goes by the records and shows their sentence as information, and gives
nobody a right. Of an account there is its name, its key epoch and the SHA-256
of its login record, as the server holds it; nobody signs that. Nothing here is
secret, and nothing is not in the backups too.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Optional

FILE = "team-changes.log"


async def _end(cur) -> tuple[int, str]:
    await cur.execute("SELECT MAX(seq) FROM team_log")
    seq = (await cur.fetchone())[0]
    if seq is None:
        return -1, ""
    await cur.execute("SELECT hash FROM team_log WHERE seq = %s", (seq,))
    return int(seq), (await cur.fetchone())[0]


async def _accounts(cur) -> dict[str, dict]:
    await cur.execute("SELECT user_id, key_epoch FROM sync_state")
    epochs = dict(await cur.fetchall())
    await cur.execute("SELECT id, username, key_fingerprint, signing_pk, encryption_pk, encrypted_keypair, "
                      "argon2_salt, auth_salt, argon2_params FROM users")
    found = {}
    for user_id, name, key, *record in await cur.fetchall():
        text = "\n".join("" if part is None else part.hex() if isinstance(part, bytes) else str(part)
                         for part in record)
        found[user_id] = {"account": user_id, "name": name, "key": key, "epoch": epochs.get(user_id) or 0,
                          "login": hashlib.sha256(text.encode()).hexdigest()}
    return found


async def fingerprint(cur) -> Optional[str]:
    """Another one after every change of the team and of somebody's password or
    keys. None: there is neither a team nor an account, the database is a new one."""
    state = [await _end(cur), sorted((a["account"], a["login"]) for a in (await _accounts(cur)).values())]
    if state == [(-1, ""), []]:
        return None
    return hashlib.sha256(json.dumps(state).encode()).hexdigest()


def _entries(directory: Path) -> list[tuple[str, dict]]:
    """(time and sentence, JSON) of each line. One that somebody or a crash broke is none."""
    path, found = directory / FILE, []
    for line in path.read_text("utf-8", "replace").split("\n") if path.exists() else ():
        sentence, _, content = line.partition("  {")
        try:
            entry = json.loads("{" + content)
        except ValueError:
            continue
        of_account = {"account": str, "login": str, "epoch": int}
        if all(isinstance(entry.get(name), kind)
               for name, kind in {"at": int, **({"hash": str} if "hash" in entry else of_account)}.items()):
            found.append((sentence, entry))
    return found


def _line(at_ms: int, sentence: str, content: dict) -> str:
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(at_ms / 1000))
    return f"{when} {sentence}  {json.dumps(content)}\n"


def _who(account: dict) -> str:
    name = "".join(c if c.isprintable() and c not in "{}" else "?" for c in account["name"])
    return f"{name} ({(account['key'] or '')[:16]})"


def _sentence(record: dict, people: dict[str, dict]) -> str:
    """``record`` for people, with the names of today."""
    def who(user_id: str) -> str:
        return _who(people[user_id]) if user_id in people else user_id

    body = json.loads(record["body"])
    data = body["data"]
    person = who(data["user_id"]) if "user_id" in data else ""
    said = {
        "genesis": "{person} founded the team",
        "member.add": "{person} added as {role}",
        "member.role": "{person} is {role} now",
        "member.remove": "{person} removed",
        "member.keys": "{person} has new keys",
        "folder.key": "folder {folder} has a new key (number {gen})",
        "access.set": "{person} may {level} folder {folder}" if data.get("level") else
                      "{person} may not open folder {folder} any more",
        "org.recovery": "the recovery key of the team changed",
        "org.recovery.wrap": "new recovery shares of the team",
    }.get(body["type"], body["type"])
    return f"{said.format(**{**data, 'person': person})}, by {who(body['author'])}"


async def write_new(cur, directory: Path) -> None:
    """Adds what is not in the file yet. Under backup.LOCK; again after a crash."""
    known = [content for _, content in _entries(directory)]
    hashes = {c.get("hash") for c in known}
    before = {c["account"]: c for c in known if "hash" not in c}
    people = await _accounts(cur)
    await cur.execute("SELECT hash, body, sig, created_at FROM team_log ORDER BY seq")
    lines = []
    for record_hash, body, sig, at_ms in await cur.fetchall():
        if record_hash not in hashes:
            record = {"body": body, "sig": sig}  # as a device sent it
            lines.append(_line(at_ms, _sentence(record, people), {"at": at_ms, "hash": record_hash, "record": record}))
    now_ms = int(time.time() * 1000)
    for user_id, account in sorted(people.items()):
        last = before.get(user_id)
        if last is None or last["login"] != account["login"]:
            said = ("has an account" if last is None
                    else "has a new password or new keys" if account["epoch"] >= last["epoch"]
                    else "has an earlier password or earlier keys again")
            lines.append(_line(now_ms, f"{_who(account)} {said}", {"at": now_ms, **account}))
    append(directory, lines)


async def lost(cur, directory: Path, since: float) -> list[str]:
    """The sentences written after ``since`` about what this database does not
    know (any more)."""
    await cur.execute("SELECT hash FROM team_log")
    here = {row[0] for row in await cur.fetchall()} | {a["login"] for a in (await _accounts(cur)).values()}
    return [sentence for sentence, content in _entries(directory)
            if content["at"] >= since * 1000
            and content.get("hash", content.get("login")) not in here]


def append(directory: Path, lines: list[str]) -> None:
    if not lines:
        return
    path = directory / FILE
    handle = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(handle, "r+b") as file:
        size = file.seek(0, os.SEEK_END)
        if size:
            file.seek(size - 1)
            if file.read(1) != b"\n":  # a crash left half a line
                file.write(b"\n")
        file.write("".join(lines).encode())
        file.flush()
        os.fsync(file.fileno())
