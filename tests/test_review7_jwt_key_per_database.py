"""Review 7c10379 (server, medium): a wiped database took revoked JWTs again.

The revoked tokens and the token epochs live in the database, the JWT key in
jwt_key.bin. A server whose database was wiped (or set up anew) with the key
file kept took every unexpired token it had revoked again. Each database now
has a random id (server_instance) and the JWT key is derived from the file's
key and that id, so a new database refuses every token of the old one.
"""

from __future__ import annotations

import jwt
import pytest
from nacl.signing import SigningKey

from server.app import main
from server.app.auth import create_jwt, verify_jwt
from server.app.config import JWTKeyManager, ServerConfig
from server.app.database import Database
from server.app.dependencies import get_jwt_manager
from tests.schema_double import Maria


@pytest.mark.asyncio
async def test_each_database_keeps_one_random_id():
    kept, wiped = Maria(), Maria()
    first = kept.server()
    await first.create_schema()
    again = kept.server()
    await again.create_schema()
    fresh = wiped.server()
    await fresh.create_schema()
    assert first.instance_id == again.instance_id and len(first.instance_id) == 32
    assert fresh.instance_id != first.instance_id


def test_a_token_of_another_database_is_refused(tmp_path):
    key_file = tmp_path / "jwt_key.bin"
    key_file.write_bytes(bytes(SigningKey.generate()))
    old = JWTKeyManager(str(key_file))
    old.bind_database(b"a" * 32)
    token = create_jwt(old.signing_key, "USER0000000000000000000001", "alice", False)

    same = JWTKeyManager(str(key_file))
    same.bind_database(b"a" * 32)
    assert verify_jwt(token, same.verify_key_bytes)["sub"] == "USER0000000000000000000001"

    for other in (b"b" * 32, None):
        new = JWTKeyManager(str(key_file))
        if other is not None:
            new.bind_database(other)
        with pytest.raises(jwt.InvalidTokenError):
            verify_jwt(token, new.verify_key_bytes)


@pytest.mark.asyncio
async def test_the_server_signs_with_the_key_of_its_database(tmp_path, monkeypatch):
    key_file = tmp_path / "jwt_key.bin"
    monkeypatch.setattr(ServerConfig, "from_env", classmethod(
        lambda cls: ServerConfig(jwt_signing_key_path=str(key_file), hmac_server_secret="s" * 32)
    ))

    async def _idle(*_args, **_kwargs):
        return None

    monkeypatch.setattr(main, "_periodic_cleanup", _idle)
    monkeypatch.setattr(main, "_db_watchdog", _idle)

    async def _token_of(maria: Maria) -> tuple[str, bytes]:
        async def connect(self):
            return None

        async def close(self):
            return None

        monkeypatch.setattr(main, "Database", lambda config: maria.server())
        monkeypatch.setattr(Database, "connect", connect)
        monkeypatch.setattr(Database, "close", close)
        async with main.lifespan(main.app):
            mgr = get_jwt_manager()
            return create_jwt(mgr.signing_key, "USER0000000000000000000001", "alice", False), mgr.verify_key_bytes

    token, _ = await _token_of(Maria())
    _, wiped_key = await _token_of(Maria())  # same jwt_key.bin, a new database
    with pytest.raises(jwt.InvalidTokenError):
        verify_jwt(token, wiped_key)
