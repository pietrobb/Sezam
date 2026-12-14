"""R13 reseed-authority (triage d13-tle1, side finding): a reseed or a rejoin
brought a revoked session token back to life.

A key change bumps users.token_epoch and so revokes every older token of the
account; a logout puts the token's jti in revoked_tokens. Both live in the
database. 'sezam server reseed' (an empty server) and 'sezam server rejoin'
(a server restored from a backup older than the member's account) make the
account's row again with token_epoch 0, and the replayed team log bumps it
only a few times: a token revoked before the loss matched the epoch again,
and its holder read the account's ciphertext (writes still need the
account's signing key). A token issued before the row was made is now no
token of that row (dependencies.issued_before_account): the server answers
401 token_revoked, and a fresh sign-in works as before.

Production note: a database lost with its server_instance row gets a new
JWT key at the next start (review 7c10379); a backup restore keeps the
instance and its key, so the rejoin after a restore is the path a deployed
server reaches. The reseed case is covered the same way for a database set
up again under a running server (and for the state machine, whose reset
keeps the key).
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.vault.reseed import rejoin_server, reseed_server
from tests.test_ai_r3_reseed import NEW_PASSWORD, _seeded_laptop, _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _forget_server_cache


LATEST = "reseed-latest-pw!"


def _status(url: str, token: str) -> int:
    """The answer to a read of the account's objects with ``token``."""
    from sezam.vault.sync_common import ServerError

    try:
        cli._server_request(url, "GET", "/api/sync?since=0", token=token)
    except ServerError as exc:
        return exc.status
    return 200


def _change_password(vault, url: str, old: str, new: str) -> None:
    proof = vault.change_password(old, new)
    proof[:] = b"\x00" * len(proof)
    vault.unlock(new)
    _client(vault, url).push()  # the key change bumps the token epoch


def test_a_token_revoked_by_a_key_change_stays_dead_after_a_reseed(server, tmp_path):  # noqa: F811
    from server.app.auth import verify_jwt
    from server.app.dependencies import get_jwt_manager

    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Servers")
    cli._server_connect_flow(url, laptop, PASSWORD)
    _change_password(laptop, url, PASSWORD, NEW_PASSWORD)
    old = _client(laptop, url)._token
    assert _status(url, old) == 200
    _change_password(laptop, url, NEW_PASSWORD, LATEST)
    assert _status(url, old) == 401, "the key change did not revoke the old session"

    _wipe(db)
    _forget_server_cache()
    assert reseed_server(laptop, url, LATEST)["conflicts"] == []
    user = db._storage["users"][0]
    tep = verify_jwt(old, get_jwt_manager().verify_key_bytes)["tep"]
    assert int(user["token_epoch"]) == tep, "the reseeded epoch differs from the old token's (the test's premise)"

    assert _status(url, old) == 401, "the reseed brought the revoked session back"
    fresh = _client(laptop, url)
    fresh.pull()  # a new sign-in works
    assert _status(url, fresh._token) == 200
    laptop.lock()


def test_a_logged_out_token_stays_dead_after_a_reseed(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _seeded_laptop(url, db, tmp_path)
    client = _client(laptop, url)
    token = client._token
    cli._server_request(url, "POST", "/api/auth/logout", {}, token=token)
    assert _status(url, token) == 401

    _wipe(db)
    _forget_server_cache()
    assert reseed_server(laptop, url, NEW_PASSWORD)["conflicts"] == []
    # revoked_tokens went with the database; the epoch matches again.
    assert _status(url, token) == 401, "the reseed brought the logged-out session back"
    assert _status(url, _client(laptop, url)._token) == 200
    laptop.lock()


def test_a_token_logged_out_before_the_restore_stays_dead_after_the_rejoin(server, tmp_path, monkeypatch):  # noqa: F811
    from server.app.auth import verify_jwt
    from server.app.dependencies import get_jwt_manager
    from tests.test_team_log_desktop import _confirm_founder, _found_with_bob

    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    admin.create_node("Ops")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    backup = copy.deepcopy(db._storage)
    invitation = client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    bob = _vault(tmp_path / "bob", "bob")
    cli._server_register_and_upload(
        url, bob, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
        genesis_hash=invitation.get("genesis_hash"),
    )
    bob_id = bob.db.get_meta("user_id")
    client.approve_user(bob_id)
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    admin.create_entry(admin.db.get_meta("root_node_id"), "after the backup", [{"key": "k", "value": "v"}])
    client.push()
    _client(bob, url).pull()  # bob's device holds the log that names it
    _change_password(bob, url, PASSWORD, NEW_PASSWORD)  # bob's token epoch 1
    stolen = _client(bob, url)._token
    assert _status(url, stolen) == 200
    cli._server_request(url, "POST", "/api/auth/logout", {}, token=stolen)  # e.g. a lost laptop's session
    assert _status(url, stolen) == 401

    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))  # the instance and its JWT key are the backup's
    _forget_server_cache()
    _resync_and_push(client)
    assert rejoin_server(bob, url, NEW_PASSWORD)["conflicts"] == []
    row = next(u for u in db._storage["users"] if u["id"] == bob_id)
    tep = verify_jwt(stolen, get_jwt_manager().verify_key_bytes)["tep"]
    assert int(row["token_epoch"] or 0) == tep, "the rejoined epoch differs from the old token's (the test's premise)"

    assert _status(url, stolen) == 401, "the rejoin brought the logged-out session back"
    assert _status(url, _client(bob, url)._token) == 200
    admin.lock()
    bob.lock()


def _resync_and_push(client) -> None:
    from sezam.vault.sync_common import SERVER_ROLLBACK_META

    client.pull()
    assert client._db.get_meta(SERVER_ROLLBACK_META)
    client.full_resync(confirmed=True)
    client.push()
