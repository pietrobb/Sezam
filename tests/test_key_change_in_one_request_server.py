"""The server's half of a key change in one request (docs/ROOT_CAUSE_PLAN.md, step 3.1).

A password, own keys or printed recovery shares change on the server or not at
all. For that one push has to carry everything that belongs together:
- what a person with new keys seals to himself (the shared folders the log
  lets him open), so nobody waits for the admin's next visit;
- an own key his device cannot open, by name: it stays as it is and stops
  nothing, while one the device did not know still refuses the change;
- the printed shares' blob with its records in the team log.
"""

from __future__ import annotations

import os

import pytest

from tests.test_lone_admin_org_recovery import _store_body
from tests.test_review2_rotation_server import (
    DEK_ID,
    _dek,
    _keypair,
    _rotation,
    _seeded,
    _server_dek,
)
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_jwt,
    _sign_sync_object,
    app_client,
    mock_db,
)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, Team, _auth, _founded, _row
from tests.test_team_log_server_push import _errors, _obj, _push, _team_folder

ENVELOPE = "01JV0000000000000000000021"
OTHER_DEK = "ROTDEK00000000000000000002"
NEW_KEY = "7a" * 32


def _own(team, who: str, target: str, level: str, obj_id: str = ENVELOPE, **kw) -> dict:
    return _obj(team.sk[who], obj_id, "envelope", b"e" * 80, parent=K1, target=target, level=level, **kw)


# ── What a person seals to himself ──


@pytest.mark.asyncio
async def test_a_member_seals_to_himself_what_the_log_lets_him_open(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    await _team_folder(app_client, team)
    for who, level, obj_id in ((BOB, "write", ENVELOPE), (CAROL, "read", ENVELOPE[:-1] + "2")):
        resp = await _push(app_client, team, who, [_own(team, who, who, level, obj_id)])
        assert resp.status_code == 200, resp.text
        assert [a["id"] for a in resp.json()["accepted"]] == [obj_id]
    # His next keys: the envelope to the old ones is his to take back.
    gone = await _push(app_client, team, BOB, [_own(team, BOB, BOB, "write", version=2, deleted=1)])
    assert gone.status_code == 200, gone.text


@pytest.mark.asyncio
async def test_a_member_seals_only_to_himself_and_only_what_he_holds(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    await _team_folder(app_client, team)
    # Not more than the log gives him, and to nobody else.
    assert _errors(await _push(app_client, team, CAROL, [_own(team, CAROL, CAROL, "write")])) == [
        "envelope access differs from the team log"
    ]
    assert _errors(await _push(app_client, team, BOB, [_own(team, BOB, CAROL, "read")])) == [
        "target_user_id is admin only"
    ]
    # Taken off the folder he seals nothing of it, also before its new key.
    record = team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": BOB, "level": None})
    team.accept(record)
    assert (await _push(app_client, team, ADMIN, [], [record])).status_code == 200
    assert _errors(await _push(app_client, team, BOB, [_own(team, BOB, BOB, "write")])) == [
        "team log gives this account no access to the key"
    ]


@pytest.mark.asyncio
async def test_a_member_does_not_replace_the_admins_envelope(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    await _team_folder(app_client, team)
    assert (await _push(app_client, team, ADMIN, [_own(team, ADMIN, BOB, "write")])).status_code == 200
    assert _errors(await _push(app_client, team, BOB, [_own(team, BOB, BOB, "write", version=2)])) == [
        "target_user_id is admin only"
    ]


# ── A key the device cannot open ──


@pytest.mark.asyncio
async def test_a_named_key_that_does_not_open_stops_no_change(app_client, mock_db):  # noqa: F811
    sk, token = await _seeded(app_client, mock_db)
    lost = {**_dek(sk, 1, b"opens under no known password"), "id": OTHER_DEK}
    lost["signature"] = _sign_sync_object(
        sk, OTHER_DEK, "dek", lost["parent_ref"], None, 0, 1, lost["payload_hash"])
    assert (await app_client.post("/api/sync", json={
        "objects": [lost], "atomic_batch": False}, headers=_auth(token))).status_code == 200

    async def change(named: list[str]):
        rotation = await _rotation(app_client, sk, _keypair(), os.urandom(32))
        return await app_client.post("/api/sync", json={
            "objects": [_dek(sk, 2, b"dek under new KEK")], "atomic_batch": True, "key_epoch": 1,
            "key_rotation": {**rotation, "unopened_deks": named},
        }, headers=_auth(token))

    unknown = await change([])
    assert unknown.status_code == 409 and unknown.json()["code"] == "key_change_misses_deks", unknown.text
    assert _server_dek(mock_db)["version"] == 1
    assert (await change([OTHER_DEK])).status_code == 200
    held = {o["id"]: o["version"] for o in mock_db._storage["vault_objects"]}
    assert held == {DEK_ID: 2, OTHER_DEK: 1}


# ── Who gave the admin role away ──


@pytest.mark.asyncio
@pytest.mark.parametrize("with_change", [True, False])
async def test_a_former_admin_seals_the_folder_keys_he_made_again(app_client, mock_db, with_change):  # noqa: F811
    """With his new password, each for the folder it is for already: refused,
    he could never change his password again, nor set one with the printed shares.
    And without: a device of his replaces a copy here that opens nowhere."""
    sk, _admin_token = await _seeded(app_client, mock_db)
    (row,) = mock_db._storage["users"]
    row["is_admin"] = 0
    headers = _auth(_create_jwt(row["id"], row["username"], False))

    async def push(dek: dict, change: bool):
        body = {"objects": [dek], "atomic_batch": True}
        if change:
            body |= {"key_epoch": 1, "key_rotation": await _rotation(app_client, sk, _keypair(), os.urandom(32))}
        return await app_client.post("/api/sync", json=body, headers=headers)

    again = _dek(sk, 2, b"dek under new KEK")
    other = {**again, "parent_ref": FOLDER}
    other["signature"] = _sign_sync_object(sk, DEK_ID, "dek", FOLDER, None, 0, 2, other["payload_hash"])
    gone = {**again, "is_deleted": 1}
    gone["signature"] = _sign_sync_object(sk, DEK_ID, "dek", again["parent_ref"], None, 1, 2, again["payload_hash"])
    for dek, change in ((other, True), (other, False), (gone, False)):
        assert _errors(await push(dek, change)) == ["invalid personal DEK metadata"]
        assert _server_dek(mock_db)["version"] == 1
    taken = await push(again, with_change)
    assert taken.status_code == 200, taken.text
    assert (_server_dek(mock_db)["version"], _server_dek(mock_db)["parent_ref"]) == (2, again["parent_ref"])


# ── The printed shares ──


def _recovery_records(team: Team, pk: str, wrap: str) -> list[dict]:
    records = []
    for kind, data in (
        ("org.recovery", {"recovery_pk": pk}),
        ("org.recovery.wrap", {"wrapped_kek": wrap, "key_epoch": 0, "threshold": 2, "total_shares": 3}),
    ):
        records.append(team.record(kind, ADMIN, data))
        team.accept(records[-1])
    return records


async def _set_up_shares(client, team: Team, **over):
    wrap = "cd" * 72
    body = {
        "objects": [], "atomic_batch": True, "team_log": _recovery_records(team, NEW_KEY, wrap),
        "org_recovery": _store_body(
            recovery_signing_pk=NEW_KEY, wrapped_kek=wrap, threshold=2, total_shares=3, key_epoch=0, **over),
    }
    return await client.post("/api/sync", json=body, headers=_auth(team.token[ADMIN]))


def _password(db, proof: bytes) -> None:
    from server.app.routers.auth import compute_auth_proof_hash

    row = _row(db, ADMIN)
    row["verify_salt"] = b"s" * 16
    row["auth_proof_hash"] = compute_auth_proof_hash(b"s" * 16, proof)


@pytest.mark.asyncio
async def test_shares_and_their_records_land_together(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    await _founded(app_client, team)
    _password(mock_db, b"p" * 32)
    resp = await _set_up_shares(app_client, team, current_auth_proof=(b"p" * 32).hex())
    assert resp.status_code == 200, resp.text
    [blob] = mock_db._storage["org_recovery_blobs"]
    assert bytes(blob["recovery_signing_pk"]).hex() == NEW_KEY
    # As new as the records it came with: it is the current one.
    assert blob["log_seq"] == team.state.head_seq == 4
    status = await app_client.get("/api/org-recovery/status", headers=_auth(team.token[ADMIN]))
    assert status.json()["configured"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("proof", [None, "00" * 32])
async def test_new_shares_without_the_password_change_nothing(app_client, mock_db, proof):  # noqa: F811
    team = Team(mock_db)
    await _founded(app_client, team)
    _password(mock_db, b"p" * 32)
    resp = await _set_up_shares(app_client, team, current_auth_proof=proof)
    assert resp.status_code == 403, resp.text
    assert not mock_db._storage.get("org_recovery_blobs")
    assert len(mock_db._storage["team_log"]) == 3
    # A guess is counted like one at a sign-in.
    assert int(_row(mock_db, ADMIN).get("recovery_attempts") or 0) == (1 if proof else 0)


@pytest.mark.asyncio
async def test_a_planted_recovery_key_does_not_vouch_for_a_new_password(app_client, mock_db):  # noqa: F811
    """A thief of the signing key names a recovery key of his own and signs the
    new password with it, all in one request."""
    from nacl.signing import SigningKey

    team = Team(mock_db)
    await _founded(app_client, team)
    _password(mock_db, b"p" * 32)
    before = dict(_row(mock_db, ADMIN))
    planted = SigningKey.generate()
    pk, wrap = bytes(planted.verify_key).hex(), "cd" * 72
    challenge = (await app_client.post(
        "/api/org-recovery/challenge", json={"username": "admin"})).json().get("challenge", "00" * 40)
    rotation = await _rotation(app_client, team.sk[ADMIN], _keypair(), os.urandom(32))
    rotation.update(
        recovery_challenge=challenge, recovery_signature=planted.sign(bytes.fromhex(challenge)).signature.hex())
    resp = await app_client.post("/api/sync", json={
        "objects": [], "atomic_batch": True, "key_epoch": 1, "key_rotation": rotation,
        "team_log": _recovery_records(team, pk, wrap),
        "org_recovery": _store_body(
            recovery_signing_pk=pk, wrapped_kek=wrap, threshold=2, total_shares=3, key_epoch=1),
    }, headers=_auth(team.token[ADMIN]))
    assert resp.status_code == 403, resp.text
    assert not mock_db._storage.get("org_recovery_blobs")
    assert len(mock_db._storage["team_log"]) == 3
    assert _row(mock_db, ADMIN)["auth_proof_hash"] == before["auth_proof_hash"]


@pytest.mark.asyncio
@pytest.mark.parametrize("bundle", ["the one the server has", "another"])
async def test_a_login_record_sent_again_does_not_vouch_for_other_shares(app_client, mock_db, bundle):  # noqa: F811
    """Whoever has the signing key alone may read the sealed login record and
    send it once more; that needs no password. So it proves nothing for the
    wrap the printed shares open: rubbish in its place locked the admin out
    who forgot the password. Another record at the same epoch is the change
    of a second device that came too late, and is told so."""
    team = Team(mock_db)
    await _founded(app_client, team)
    _password(mock_db, b"p" * 32)
    assert (await _set_up_shares(app_client, team, current_auth_proof=(b"p" * 32).hex())).status_code == 200
    [blob] = mock_db._storage["org_recovery_blobs"]
    kept = bytes(blob["wrapped_kek"])
    held = _row(mock_db, ADMIN)["encrypted_keypair"] = _keypair()
    sent = held if bundle == "the one the server has" else _keypair()
    resp = await app_client.post("/api/sync", json={
        "objects": [], "atomic_batch": True, "key_epoch": 0,
        "key_rotation": await _rotation(app_client, team.sk[ADMIN], sent, os.urandom(32)),
        "org_recovery": _store_body(
            recovery_signing_pk=NEW_KEY, wrapped_kek="ee" * 72, threshold=2, total_shares=3, key_epoch=0),
    }, headers=_auth(team.token[ADMIN]))
    assert (resp.status_code, resp.json().get("code")) == (
        (403, None) if sent is held else (409, "stale_key_epoch")), resp.text
    [blob] = mock_db._storage["org_recovery_blobs"]
    assert bytes(blob["wrapped_kek"]) == kept
