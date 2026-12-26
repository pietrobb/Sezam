"""FastAPI dependencies — DB, auth, JWT verification."""

from __future__ import annotations

import time
from typing import Annotated, Optional

from fastapi import Depends, Header, HTTPException

from .auth import token_revocation_key, verify_jwt
from .config import JWTKeyManager, ServerConfig
from .database import Database
from . import authority, log_copy, team_log
from .errors import (
    IDENTITY_KEY_RETIRED, KEY_ROTATION_REQUIRED, TEAM_LOG_REQUIRED, TOKEN_INVALID, TOKEN_REVOKED, ApiError,
)

# The session of an account whose key the team log retired (capability run 294).
KEY_ROTATION_SCOPE = "key_rotation"
KEY_RETIRED_SCOPE = "key_retired"

# Singletons (initialized in main.py lifespan)
_config: Optional[ServerConfig] = None
_db: Optional[Database] = None
_jwt_mgr: Optional[JWTKeyManager] = None


def set_globals(config: ServerConfig, db: Database, jwt_mgr: JWTKeyManager) -> None:
    global _config, _db, _jwt_mgr
    _config = config
    _db = db
    _jwt_mgr = jwt_mgr


def get_config() -> ServerConfig:
    assert _config is not None
    return _config


def get_db() -> Database:
    assert _db is not None
    return _db


def get_jwt_manager() -> JWTKeyManager:
    assert _jwt_mgr is not None
    return _jwt_mgr


async def whole_team_log(db: Database = Depends(get_db)) -> None:
    """Before every API request, its sign-in included: the team log the server
    lost and still has a copy of is whole again (main.py, log_copy.py)."""
    await log_copy.repaired(db)


async def _authenticate_user(
    authorization: Annotated[str, Header()],
    db: Database = Depends(get_db),
    jwt_mgr: JWTKeyManager = Depends(get_jwt_manager),
) -> dict:
    """Extract and verify JWT from Authorization header.

    Returns decoded JWT payload: {sub, username, is_admin, scope?, ...}
    Raises 401 if invalid/expired/revoked.
    """
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")

    token = authorization[7:]

    # Verify signature first (before DB lookup)
    try:
        payload = verify_jwt(token, jwt_mgr.verify_key_bytes)
    except Exception:
        raise ApiError(401, TOKEN_INVALID, "Invalid or expired token")

    # Check revocation (after signature verification)
    token_h = token_revocation_key(payload)
    async with db.acquire() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT 1 FROM revoked_tokens WHERE token_hash = %s", (token_h,)
            )
            if await cur.fetchone():
                raise ApiError(401, TOKEN_REVOKED, "Token revoked")
            await cur.execute(
                "SELECT username, is_admin, status, token_epoch, signing_pk, key_reset_until, created_at "
                "FROM users WHERE id = %s",
                (payload.get("sub"),),
            )
            current_user = await cur.fetchone()
            # Capability run 294: a server restored from before an identity
            # rotation gets its member.keys back from the devices, while the
            # account still signs in with the key that record retired. Its
            # session (old tokens too: the restore brought their epoch back)
            # may only read and send the rotation to the log's keys.
            # Capability run 300: and read objects only when its login also
            # proved the log's current key (the rotating device); the lost
            # device that holds the retired key alone reads the log and keys.
            retired = None
            if current_user is not None and not payload.get("scope") and current_user[4] is not None:
                state = await team_log.load_state(cur)
                if team_log.key_retired(state, payload.get("sub"), bytes(current_user[4])):
                    member = state.members.get(payload.get("sub"))
                    proved = member is not None and payload.get("kcur") == member.signing_pk
                    # Review 8595ec1 (R10-F): the member lost the device with
                    # the log's key too. An admin's key-reset grant lets the
                    # account rotate to fresh keys (readmitted by the admin).
                    granted = current_user[5] is not None and int(current_user[5]) > int(time.time() * 1000)
                    retired = KEY_ROTATION_SCOPE if proved or granted else KEY_RETIRED_SCOPE
            # INV-1 (R15-F1-S2): the team log says who the admin is; the
            # users row is its cache, the answer only without a log.
            admin = current_user is not None and await authority.team_admin(
                cur, payload.get("sub"), cached=bool(current_user[1]),
            )
            # S6: without a log, the cache's admin of several accounts only founds it.
            founder = current_user is not None and not admin and await authority.no_log_founder(
                cur, payload.get("sub"), cached=bool(current_user[1]),
            )
    if retired:
        payload["scope"] = retired

    if not current_user or current_user[2] == "revoked":
        raise HTTPException(status_code=401, detail="User is not active")
    if int(payload.get("tep") or 0) != int(current_user[3] or 0):
        raise ApiError(401, TOKEN_REVOKED, "Token revoked")
    if issued_before_account(payload, current_user[6]):
        raise ApiError(401, TOKEN_REVOKED, "Token revoked: issued before this account was set up again")
    if current_user[2] != "active" and payload.get("scope") != "keypair_upload":
        raise HTTPException(status_code=401, detail="User is not active")

    # Security-sensitive claims always come from current DB state.
    payload["username"] = current_user[0]
    payload["is_admin"] = admin
    payload["founder"] = founder

    return payload


def issued_before_account(payload: dict, created_at) -> bool:
    """Whether the token was issued before the account's row was made.

    R13 reseed-authority (triage d13-tle1): a reseed or a rejoin makes the
    row again with token_epoch 0, and the replayed log bumps it only a few
    times; a token revoked before the server lost its data (a key change, a
    logout: revoked_tokens went with the database) matched the epoch again
    and read the account's ciphertext. No token of the account issued
    before its row was made is the row's. ``iatm`` (milliseconds) decides;
    a token without it (issued before this check) by its ``iat`` second,
    so the onboarding token minted in the row's second still passes.
    """
    if created_at is None:
        return False
    issued_ms = payload.get("iatm")
    if isinstance(issued_ms, int) and not isinstance(issued_ms, bool):
        return issued_ms < int(created_at)
    return int(payload.get("iat") or 0) < int(created_at) // 1000


def _key_retired(user: dict) -> ApiError:
    """R13 d26-tl: what ends the wait comes first (the device that rotated
    syncs, then this one goes on with the current password); for a device lost
    for good, the way out this account has. The team log has one admin, so for
    it nobody can run allow-key-reset (as key_reset_way_out on the desktop)."""
    lost = (
        "this account is the team's only admin, so nobody can allow a key reset: the server's "
        "operator starts it on a new empty database (and keeps the old one), then 'sezam server reseed' "
        "on another desktop of this account."
        if user["is_admin"] else
        "an admin runs 'sezam allow-key-reset', you 'sezam rotate-identity', then the admin "
        "'sezam team-log readmit' (with your new fingerprint)."
    )
    return ApiError(
        403, IDENTITY_KEY_RETIRED,
        "This key was retired by an identity rotation the server has yet to get again. Open Sezam on "
        "the device where the keys were changed and sync it ('sezam push'), then try again here. "
        f"If that device is lost for good: {lost}",
    )


async def get_current_user(
    authorization: Annotated[str, Header()],
    db: Database = Depends(get_db),
    jwt_mgr: JWTKeyManager = Depends(get_jwt_manager),
) -> dict:
    """Require an unscoped JWT for every normal authenticated endpoint."""
    user = await _authenticate_user(authorization, db, jwt_mgr)
    if user.get("scope") == KEY_RETIRED_SCOPE:
        # #513 (stateful-deep 46519984300): 'sezam push' asks for the users
        # first; a bare 'Scoped JWT (key_retired)' gave neither cause nor way out.
        raise _key_retired(user)
    if user.get("scope") == KEY_ROTATION_SCOPE:
        # R12 TL-g: the client sends its waiting rotation on this code only.
        raise ApiError(
            403, KEY_ROTATION_REQUIRED,
            f"Scoped JWT ({KEY_ROTATION_SCOPE}) not allowed on this endpoint: send the identity "
            "rotation first ('sezam push').",
        )
    if user.get("scope"):
        raise HTTPException(
            status_code=403,
            detail=f"Scoped JWT ({user['scope']}) not allowed on this endpoint",
        )
    return user


async def get_keypair_upload_user(
    authorization: Annotated[str, Header()],
    db: Database = Depends(get_db),
    jwt_mgr: JWTKeyManager = Depends(get_jwt_manager),
) -> dict:
    """Allow a full JWT or the single onboarding scope for keypair upload."""
    user = await _authenticate_user(authorization, db, jwt_mgr)
    if user.get("scope") not in (None, "keypair_upload"):
        raise HTTPException(status_code=403, detail="Invalid token scope")
    return user


async def require_full_jwt(user: dict = Depends(get_current_user)) -> dict:
    """Require a full JWT (not onboarding scope-limited token)."""
    if user.get("scope"):
        raise HTTPException(
            status_code=403,
            detail=f"Scoped JWT ({user['scope']}) not allowed on this endpoint",
        )
    return user


async def get_rotation_user(
    authorization: Annotated[str, Header()],
    db: Database = Depends(get_db),
    jwt_mgr: JWTKeyManager = Depends(get_jwt_manager),
) -> dict:
    """A full JWT, or a retired key's session that proved the log's current key:
    pull, read keys, push its rotation."""
    user = await _authenticate_user(authorization, db, jwt_mgr)
    if user.get("scope") == KEY_RETIRED_SCOPE:
        raise _key_retired(user)
    if user.get("scope") not in (None, KEY_ROTATION_SCOPE):
        raise HTTPException(status_code=403, detail="Invalid token scope")
    return user


async def get_team_log_reader(
    authorization: Annotated[str, Header()],
    db: Database = Depends(get_db),
    jwt_mgr: JWTKeyManager = Depends(get_jwt_manager),
) -> dict:
    """Any retired key's session too: the team log and public keys only."""
    user = await _authenticate_user(authorization, db, jwt_mgr)
    if user.get("scope") not in (None, KEY_ROTATION_SCOPE, KEY_RETIRED_SCOPE):
        raise HTTPException(status_code=403, detail="Invalid token scope")
    return user


async def get_optional_reader(
    authorization: Annotated[Optional[str], Header()] = None,
    db: Database = Depends(get_db),
    jwt_mgr: JWTKeyManager = Depends(get_jwt_manager),
) -> Optional[dict]:
    """None without a session; a session that is sent must be valid (as
    get_team_log_reader)."""
    if authorization is None:
        return None
    return await get_team_log_reader(authorization, db, jwt_mgr)


async def require_admin(user: dict = Depends(get_current_user)) -> dict:
    """Require admin privileges.

    R11-P1-9: the founder (the cached admin next to other accounts, no team
    log) is told why with 409 team_log_required, not a bare 403."""
    if not user.get("is_admin"):
        if user.get("founder") and not user.get("scope"):
            raise ApiError(
                409, TEAM_LOG_REQUIRED,
                "The organisation has no team log yet, and next to its other accounts nobody is "
                "the admin without one: start it ('sezam team-log init' on the admin's desktop).",
            )
        raise HTTPException(status_code=403, detail="Admin required")
    if user.get("scope"):
        raise HTTPException(status_code=403, detail="Scoped JWT not allowed")
    return user


async def require_admin_or_founder(user: dict = Depends(get_current_user)) -> dict:
    """The admin, or without a log the account that founds it (S6: the member
    list 'sezam team-log init' signs into the genesis)."""
    if not (user.get("is_admin") or user.get("founder")):
        raise HTTPException(status_code=403, detail="Admin required")
    return user
