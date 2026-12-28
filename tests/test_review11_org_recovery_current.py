"""Review 4acfdde (R11 #2): a new org recovery setup voids the shares of the old one.

The server took a recovery proof for the stored blob's key and for every key
the team log names. A setup the log never heard of (the web's anchor failed
with only a console warning) left the log naming the previous key, and the
previous shares still reset the admin's account; so did the shares of an
admin another admin had replaced. Only the newest of the stored blob and the
logged keys counts now: the blob ranks with the log head at the time it was
stored, a logged key with its last org.recovery record.
"""

from __future__ import annotations

from server.app.auth import auth_challenge_message

import os

import pytest
from fastapi import HTTPException

from sezam.vault.key_rotation import org_recovery_server_wrap, org_recovery_signing_key
from sezam.vault.sync_common import server_error
from tests.key_changes import page_stores_recovery
from tests.server_admin_lie import users_row_deciding
from tests.test_integration_client_server import PASSWORD, _client
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review2_server_mariadb import mariadb  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)


def _store(vault, client, *, anchor: bool, replace: bool = False) -> bytes:
    """A web setup (app.js handleShamirGenerate): store, then anchorWebOrgRecovery."""
    secret = os.urandom(32)
    pk = bytes(org_recovery_signing_key(secret).verify_key).hex()
    body = {
        "wrapped_kek": org_recovery_server_wrap(vault.dek_mgr._kek, secret).hex(),
        "recovery_signing_pk": pk, "threshold": 2, "total_shares": 3,
        "key_epoch": int(vault.db.get_meta("key_epoch") or "0"),
    }
    if replace:
        body["replace_other_admin"] = True
    page_stores_recovery(client, body, vault.current_auth_proof(PASSWORD))
    if anchor:
        client.append_team_log([("org.recovery", {"recovery_pk": pk})])
    return secret


def _recovers(client, secret: bytes) -> str | None:
    """The account the shares' proof opens (web handleOrgRecovery), or None when refused."""
    challenge = client._request("POST", "/api/org-recovery/challenge")["challenge"]
    signature = org_recovery_signing_key(secret).sign(auth_challenge_message(bytes.fromhex(challenge))).signature.hex()
    try:
        return client._request("POST", "/api/org-recovery/keypair", {
            "challenge": challenge, "signature": signature,
        })["user_id"]
    except RuntimeError as exc:
        assert server_error(exc, 401), exc
        return None


def _blob_for(client, secret: bytes) -> bool:
    pk = bytes(org_recovery_signing_key(secret).verify_key).hex()
    try:
        client._request("GET", f"/api/org-recovery/blob?recovery_signing_pk={pk}")
    except RuntimeError as exc:
        assert server_error(exc, 404), exc
        return False
    return True


def test_a_setup_the_log_never_named_voids_the_older_shares(team, server):  # noqa: F811
    url, _ = server
    _, admin, admin_client, bob, _ = team
    _found_with_bob(admin_client, bob)
    admin_id = admin.db.get_meta("user_id")
    first = _store(admin, admin_client, anchor=True)
    assert _recovers(admin_client, first) == admin_id

    second = _store(admin, admin_client, anchor=False)  # the log still names the first key
    assert _recovers(admin_client, first) is None
    assert not _blob_for(admin_client, first)
    assert _recovers(admin_client, second) == admin_id
    assert _blob_for(admin_client, second)
    status = admin_client._request("GET", "/api/org-recovery/status", auth=True)
    assert status["recovery_signing_pk"] == bytes(org_recovery_signing_key(second).verify_key).hex()

    # Its anchor arriving later changes nothing.
    admin_client.append_team_log([("org.recovery", {
        "recovery_pk": bytes(org_recovery_signing_key(second).verify_key).hex(),
    })])
    assert _recovers(admin_client, first) is None
    assert _recovers(admin_client, second) == admin_id


def test_another_admins_setup_voids_the_replaced_admins_shares(team, server):  # noqa: F811
    url, db = server
    _, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    first = _store(admin, admin_client, anchor=True)  # the log names it for admin

    bob_id = bob.db.get_meta("user_id")
    next(u for u in db._storage["users"] if u["id"] == bob_id)["is_admin"] = 1
    bob_client = _client(bob, url)  # an admin by the users row only, not by the log
    with pytest.raises(RuntimeError) as refused:  # INV-1 (R15-F1-S2): the log says who the admin is
        _store(bob, bob_client, anchor=False, replace=True)
    assert server_error(refused.value, 403), refused.value
    assert _recovers(bob_client, first) == admin.db.get_meta("user_id")
    # A server that still takes the users row let him replace it: the newest counts.
    with users_row_deciding():
        second = _store(bob, bob_client, anchor=False, replace=True)
    assert _recovers(bob_client, first) is None
    assert not _blob_for(bob_client, first)
    assert _recovers(bob_client, second) == bob_id


@pytest.mark.asyncio
async def test_a_database_from_before_log_seq_is_refused_unaltered(mariadb):  # noqa: F811
    """On a real MariaDB (review 12 of d70aba5, part 3): no migration adds
    the log_seq column or backfills it any more."""
    async with mariadb.acquire() as conn:
        async with conn.cursor() as cur:
            await cur.execute("ALTER TABLE org_recovery_blobs DROP COLUMN log_seq")
    with pytest.raises(HTTPException) as refused:
        await mariadb.create_schema()
    assert "org_recovery_blobs.log_seq" in refused.value.reason
    async with mariadb._connection() as conn:  # acquire() refuses from now on
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
                "AND TABLE_NAME = 'org_recovery_blobs' AND COLUMN_NAME = 'log_seq'"
            )
            assert (await cur.fetchone())[0] == 0
