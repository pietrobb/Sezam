"""Certified retired identity keys an account brings back to an emptied server.

R18 #513: a reseed (or rejoin) registered only the account's current keys.
Its other device, still signing in with a key another device rotated away,
got a plain 401 instead of the 409 "Identity key rotated" that makes it take
the new keypair over with the password: the archive rows the 409 depends on
were lost with the database. The device that reseeds sends the rotation
certificates it kept. Each one is self-authenticating, exactly as when the
rotation was first pushed (routers/sync._rotate_identity): the old key
authorized its successor and the successor signed the certificate, and the
chain ends at the keys the request proved. retired_seq is the last commit
before the account came back, so no object on the new server is trusted
under a retired key.
"""

from __future__ import annotations

import hashlib

from fastapi import HTTPException
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .auth import key_rotation_message


def checked(user_id: str, signing_pk: bytes, encryption_pk: bytes, archives) -> list[tuple]:
    """The archives as rows to insert; 400 if any certificate does not verify."""
    encryption_of = {signing_pk: encryption_pk}
    entries = []
    for archive in archives:
        old_signing = bytes.fromhex(archive.signing_pk)
        if old_signing in encryption_of:
            raise HTTPException(status_code=400, detail="An archived identity key is listed twice")
        encryption_of[old_signing] = bytes.fromhex(archive.encryption_pk)
        entries.append((old_signing, archive))
    rows = []
    for old_signing, archive in entries:
        successor = bytes.fromhex(archive.successor_signing_pk)
        if successor not in encryption_of or successor == old_signing:
            raise HTTPException(status_code=400, detail="An archived identity key names no successor")
        message = key_rotation_message(
            user_id, old_signing, encryption_of[old_signing], successor, encryption_of[successor]
        )
        try:
            VerifyKey(old_signing).verify(message, bytes.fromhex(archive.authorization_signature))
            VerifyKey(successor).verify(message, bytes.fromhex(archive.rotation_signature))
        except (BadSignatureError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid rotation certificate")
        rows.append((
            old_signing, encryption_of[old_signing],
            hashlib.sha256(old_signing + encryption_of[old_signing]).hexdigest(),
            successor, bytes.fromhex(archive.rotation_signature),
            bytes.fromhex(archive.authorization_signature),
        ))
    return rows


async def restore(cur, user_id: str, rows: list[tuple], now_ms: int) -> None:
    """Insert the checked rows; call after taking the commit_counter lock."""
    if not rows:
        return
    await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1")
    counter = await cur.fetchone()
    retired_seq = int(counter[0]) - 1 if counter else 0
    from ulid import ULID

    for old_signing, old_encryption, fingerprint, successor, certificate, authorization in rows:
        await cur.execute(
            "INSERT INTO user_key_archives (id, user_id, signing_pk, encryption_pk, "
            "key_fingerprint, archived_at, successor_signing_pk, rotation_signature, "
            "authorization_signature, retired_seq) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (str(ULID()), user_id, old_signing, old_encryption, fingerprint, now_ms,
             successor, certificate, authorization, retired_seq),
        )
