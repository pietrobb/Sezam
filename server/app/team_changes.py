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
nobody a right.

Of an account there is its whole login record: its name, the keypair and every
own key as its password seals them, and what the server checks the password by.
All of it in one line or nothing. So the file is as secret as a backup (0600),
and whoever may write to it can take a password back to an earlier one, or lock
people out. When the database went back to an older state, ``put_back`` takes the
newer login out of it: a password changed because it leaked stays dead, and the
one people know opens the vault.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
import secrets
import time
from pathlib import Path
from typing import Annotated, Collection, Optional

from pydantic import BaseModel, Field

from .models.schemas import SyncObject

logger = logging.getLogger(__name__)

FILE = "team-changes.log"
# The columns of ``users`` a password change writes; ``login`` is made of the first six.
_LOGIN = ("signing_pk", "encryption_pk", "encrypted_keypair", "argon2_salt", "auth_salt", "argon2_params",
          "verify_salt", "auth_proof_hash")


_Hex = Annotated[str, Field(pattern="^([0-9a-f]{2})*$")]


class Login(BaseModel):
    """The login record in a line."""
    epoch: int
    signing_pk: _Hex
    encryption_pk: _Hex
    encrypted_keypair: _Hex
    argon2_salt: _Hex
    auth_salt: _Hex
    argon2_params: Optional[str]
    verify_salt: _Hex
    auth_proof_hash: str
    keys: list[SyncObject]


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
    await cur.execute(f"SELECT id, username, key_fingerprint, {', '.join(_LOGIN)} FROM users")
    found = {}
    for user_id, name, key, *record in await cur.fetchall():
        record = [part.hex() if isinstance(part, bytes) else part for part in record]
        login = "\n".join("" if part is None else part for part in record[:6])
        found[user_id] = {"account": user_id, "name": name, "key": key, "epoch": epochs.get(user_id) or 0,
                          "login": hashlib.sha256(login.encode()).hexdigest(), **dict(zip(_LOGIN, record))}
    return found


async def _own_keys(cur, user_id: str) -> list[dict]:
    """The keys a password change seals again, as a device sends them."""
    await cur.execute(
        "SELECT id, payload, parent_ref, version, payload_hash, client_signature, dek_scope FROM vault_objects "
        "WHERE owner_id = %s AND object_type = 'dek' AND is_deleted = 0", (user_id,))
    return [{"id": r[0], "object_type": "dek", "payload": base64.b64encode(r[1]).decode(), "parent_ref": r[2],
             "version": r[3], "payload_hash": r[4], "signature": (r[5] or b"").hex(), "scope": r[6]}
            for r in await cur.fetchall()]


async def fingerprint(cur) -> Optional[str]:
    """Another one after every change of the team and of somebody's password or
    keys. None: there is neither a team nor an account, the database is a new one."""
    state = [await _end(cur), sorted((a["account"], a["login"]) for a in (await _accounts(cur)).values())]
    if state == [(-1, ""), []]:
        return None
    return hashlib.sha256(json.dumps(state).encode()).hexdigest()


def entries(directory) -> list[tuple[str, dict]]:
    """(time and sentence, JSON) of each line. One that somebody or a crash broke is none."""
    path, found = Path(directory) / FILE, []
    for line in path.read_text("utf-8", "replace").split("\n") if path.exists() else ():
        sentence, _, content = line.partition("  {")
        try:
            entry = json.loads("{" + content)
        except (ValueError, RecursionError):
            continue
        of_account = {"account": str, "login": str, "epoch": int}
        if all(isinstance(entry.get(name), kind)
               for name, kind in {"at": int, **({"hash": str} if "hash" in entry else of_account)}.items()):
            found.append((sentence, entry))
    return found


def _sum(entry: dict) -> str:
    text = json.dumps({name: part for name, part in entry.items() if name != "sum"}, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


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


async def write_new(conn, directory: Path, settled: Optional[Collection[str]] = None) -> None:
    """Adds what is not in the file yet. Under backup.LOCK; again after a crash.
    ``settled``: the accounts that go on with the login they have in this
    database, so it is their last line; None: all. Of the others only one the
    file never had, and none older than their last line (an image of the disk
    from before the file began): what stands last counts as the newest."""
    known = [content for _, content in entries(directory)]
    hashes = {c.get("hash", c.get("login")) for c in known}
    before = {c["account"]: c for c in known if "hash" not in c}
    lines = []
    async with conn.cursor() as cur:
        # One moment of the database: a login and its keys, never those of two passwords.
        await cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        await cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        people = await _accounts(cur)
        await cur.execute("SELECT hash, body, sig, created_at FROM team_log ORDER BY seq")
        for record_hash, body, sig, at_ms in await cur.fetchall():
            if record_hash not in hashes:
                record = {"body": body, "sig": sig}  # as a device sent it
                lines.append(_line(at_ms, _sentence(record, people),
                                   {"at": at_ms, "hash": record_hash, "record": record}))
        now_ms = int(time.time() * 1000)
        for user_id, account in sorted(people.items()):
            last = before.get(user_id, {})
            same = last.get("login") == account["login"]
            older = account["login"] in hashes or account["epoch"] < last.get("epoch", 0)
            if (same and "sum" in last) or (older and settled is not None and user_id not in settled):
                continue
            said = ("has an account" if not last
                    else "has the same password and keys as before" if same  # an older Sezam wrote no record
                    else "has a new password or new keys" if account["epoch"] >= last["epoch"]
                    else "has an earlier password or earlier keys again")
            entry = {"at": now_ms, **account, "keys": await _own_keys(cur, user_id)}
            lines.append(_line(now_ms, f"{_who(account)} {said}", {**entry, "sum": _sum(entry)}))
        await conn.rollback()
    append(directory, lines)


def _newer(lines: list[tuple[str, dict]], here: set[str], since_ms: float = math.inf) -> list[tuple[str, dict]]:
    """The lines behind the last one the database knows (``here``): of the team
    log, and of each account. The order of the lines says what is newer, not
    their time: a clock may have been set back. Of what the database knows no
    line at all, those since ``since_ms``."""
    def of(entry: dict) -> str:
        return "" if "hash" in entry else entry["account"]

    last = {of(entry): n for n, (_, entry) in enumerate(lines) if entry.get("hash", entry.get("login")) in here}
    return [(sentence, entry) for n, (sentence, entry) in enumerate(lines)
            if (n > last[of(entry)] if of(entry) in last else entry["at"] >= since_ms)]


async def lost(cur, lines: list[tuple[str, dict]], since: float) -> list[str]:
    """The sentences about what this database, of the time ``since``, does not
    know (any more)."""
    await cur.execute("SELECT hash FROM team_log")
    here = {row[0] for row in await cur.fetchall()} | {a["login"] for a in (await _accounts(cur)).values()}
    return [sentence for sentence, _ in _newer(lines, here, since * 1000)]


# -- A newer login, back into an older database --------------------------------

def _login(entry: dict) -> Optional[Login]:
    """None: an older Sezam wrote no record there, or it is not as it was written."""
    try:
        return Login(**entry) if entry.get("sum") == _sum(entry) else None
    except ValueError:
        return None


async def _keys_for(cur, now: dict, new: Login) -> Optional[list]:
    """(version now, key, what is written) of the keys that come with ``new``.
    None when it does not fit ``now`` as a whole: other identity keys (step 4),
    or an own key of this database is not in it, or no newer there. That one
    would stay under the other password, and its folder closed for good."""
    from .routers.sync import _check_objects

    if (new.signing_pk, new.encryption_pk) != (now["signing_pk"], now["encryption_pk"]):
        return None
    signer = bytes.fromhex(now["signing_pk"])
    checked, theirs, found = _check_objects(new.keys, (signer,)), {key.id: key for key in new.keys}, []
    for mine in await _own_keys(cur, now["account"]):
        key = theirs.get(mine["id"])
        if key is None:
            return None
        if (key.version, key.payload_hash) == (mine["version"], mine["payload_hash"]):
            continue  # no password opened it, so the change left it: a damaged one has no signature either
        if key.version <= mine["version"] or not checked[id(key)].verified.get(signer):
            return None
        found.append((mine["version"], key, checked[id(key)]))
    return found


async def _found(cur, lines: list[tuple[str, dict]]) -> list[tuple[dict, Login, list]]:
    """For each account the newest login behind the one it has here that fits."""
    people = await _accounts(cur)
    found = {}
    for _, entry in reversed(_newer(lines, {a["login"] for a in people.values()})):
        user_id = entry.get("account")
        if user_id in people and user_id not in found and (new := _login(entry)) is not None:
            if (keys := await _keys_for(cur, people[user_id], new)) is not None:
                found[user_id] = people[user_id], new, keys
    return list(found.values())


async def put_back(conn, lines: list[tuple[str, dict]]) -> list[str]:
    """The database may have gone back to an older state: a backup, or an image
    of the disk. Who has a newer login in ``lines`` gets it, as his password
    change wrote it, in one transaction for all. Returns who, for the operator.

    ``lines`` are read before this looks into the database: then a login that
    changes meanwhile is one they do not know, and stays."""
    from . import team_log, whole
    from .routers.sync import replace_key_material

    async with conn.cursor() as cur:
        if not await _found(cur, lines):
            return []
        await conn.begin()
        try:
            # The first lock of every push, too; what it sees now is the last state.
            await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE")
            first = next_seq = int((await cur.fetchone())[0])
            now_ms, who = int(time.time() * 1000), []
            for now, new, keys in await _found(cur, lines):
                user_id = now["account"]
                # Never an epoch the devices know with other keys, nor a session of an older password.
                epoch = max(new.epoch, now["epoch"] + 1)
                await cur.execute("SELECT token_epoch FROM users WHERE id = %s FOR UPDATE", (user_id,))
                token_epoch = int((await cur.fetchone())[0]) + epoch - now["epoch"]
                await replace_key_material(
                    cur, user_id, now["epoch"], now_ms, bytes.fromhex(new.encrypted_keypair),
                    bytes.fromhex(new.argon2_salt), bytes.fromhex(new.auth_salt), bytes.fromhex(new.verify_salt),
                    new.auth_proof_hash, new.argon2_params, token_epoch)
                await cur.execute(
                    "INSERT INTO sync_state (user_id, last_push_seq, last_pull_seq, last_activity, key_epoch) "
                    "VALUES (%s, 0, 0, %s, 0) ON DUPLICATE KEY UPDATE user_id = user_id", (user_id, now_ms))
                await cur.execute("UPDATE sync_state SET key_epoch = %s WHERE user_id = %s", (epoch, user_id))
                for version, key, written in keys:
                    await cur.execute(
                        "UPDATE vault_objects SET payload = %s, version = %s, commit_seq = %s, payload_hash = %s, "
                        "client_signature = %s, modified_at = %s, parent_ref = %s, dek_scope = %s "
                        "WHERE id = %s AND version = %s",
                        (written.payload, key.version, next_seq, key.payload_hash, written.signature, now_ms,
                         key.parent_ref, key.scope, key.id, version))
                    next_seq += 1  # every device gets it with its next pull
                who.append(_who(now))
            if next_seq > first:
                await whole.commit(cur, next_seq, await team_log.load_state(cur))
                await cur.execute("INSERT INTO commit_log (last_seq, first_seq, token) VALUES (%s, %s, %s)",
                                  (next_seq - 1, first, secrets.token_hex(16)))
            await conn.commit()
        finally:
            await conn.rollback()  # nothing any more after the commit
    for person in who:
        logger.warning("The database is older than the password of %s: the newer one was put back", person)
    return who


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
