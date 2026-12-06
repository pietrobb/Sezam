"""Review 12 of d70aba5, part 3 (legacy): "cesta write_acl".

write_acl is a cache of the team log's access.set records (ROOT_CAUSE_PLAN K1,
DESIGN_TEAM_LOG §5). The push still had an older path: an envelope on a key
the log does not know wrote write_acl from its unsigned access_level, and a
"re-seal" of a grant from before the log let an admin hand such a key to
another account again without an access.set. Organisations without a log are
one account (S6) and there is no older version to serve, so an envelope gives
no write access at all and a key outside the log goes to nobody else.
"""

from __future__ import annotations

import hashlib

import pytest

from tests.test_server_spec import app_client, mock_db  # noqa: F401  (fixtures)
from tests.test_team_log_server import ADMIN, BOB, Team
from tests.test_team_log_server_push import _acl, _entry, _errors, _obj, _push, _sealed, _team_folder

OUTSIDE, KEY = "01JN000000000000000000000E", "01JD000000000000000000000E"
OLD, NEW = "01JV000000000000000000000F", "01JV000000000000000000000E"
BOBS_ENTRY = "01JE00000000000000000000B1"


async def _admin_folder_outside_the_log(app_client, team: Team, mock_db) -> None:  # noqa: F811
    await _team_folder(app_client, team)
    sk = team.sk[ADMIN]
    resp = await _push(app_client, team, ADMIN, [
        _obj(sk, OUTSIDE, "node", _sealed(KEY)),
        _obj(sk, KEY, "dek", b"wrapped own" * 8, parent=OUTSIDE),
    ])
    assert resp.status_code == 200, resp.text
    # A live write grant to Bob that no access.set ever made (the server's
    # database holds it; nothing in the log vouches for it).
    mock_db._storage["vault_objects"].append({
        "id": OLD, "object_type": "envelope", "parent_ref": KEY, "target_user_id": BOB,
        "access_level": "write", "owner_id": ADMIN, "version": 1, "is_deleted": 0,
        "payload_hash": hashlib.sha256(b"e" * 80).hexdigest(),
    })


@pytest.mark.asyncio
async def test_a_reseal_outside_the_log_gives_bob_no_key_and_no_write(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    await _admin_folder_outside_the_log(app_client, team, mock_db)
    sk = team.sk[ADMIN]
    grant = _obj(sk, NEW, "envelope", b"e" * 80, parent=KEY, target=BOB, level="write")
    tombstone = _obj(sk, OLD, "envelope", b"", parent=KEY, target=BOB, level="write", version=2,
                     deleted=1)
    assert _errors(await _push(app_client, team, ADMIN, [tombstone, grant])) == [
        "team log: another account gets a key only with an access.set"]
    assert not any(o["id"] == NEW for o in mock_db._storage["vault_objects"])
    assert (BOB, OUTSIDE) not in _acl(mock_db)
    # Bob writes nothing into the admin's folder on the strength of it.
    resp = await _push(app_client, team, BOB, [_entry(team, BOB, KEY, BOBS_ENTRY, parent=OUTSIDE)])
    assert resp.status_code == 409, resp.text
    assert not any(o["id"] == BOBS_ENTRY for o in mock_db._storage["vault_objects"])


@pytest.mark.asyncio
async def test_an_envelope_never_writes_write_acl(app_client, mock_db):  # noqa: F811
    """The admin's own envelope at level write on a key outside the log (an
    identity rotation re-seals its own keys) leaves write_acl to the log."""
    team = Team(mock_db)
    await _admin_folder_outside_the_log(app_client, team, mock_db)
    before = _acl(mock_db)
    own = _obj(team.sk[ADMIN], NEW, "envelope", b"e" * 80, parent=KEY, target=ADMIN, level="write")
    assert (await _push(app_client, team, ADMIN, [own])).status_code == 200
    assert _acl(mock_db) == before
