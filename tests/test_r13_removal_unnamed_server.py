"""R13 lost grant, A, the server's half: it takes the signed removal of a
member its log does not name whatever its users table says of the account (a
wrong answer kept the removal out of the log), and nothing else on those keys."""

from __future__ import annotations

import pytest

from sezam import teamlog as tl
from tests.test_server_spec import app_client, mock_db  # noqa: F401  (fixtures)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, Team, _append, _auth, _row

GONE = "01JM0000000000000000000009"


async def _restore(client, team, *records):
    return await client.post("/api/team-log/restore", json={"records": list(records)}, headers=_auth(team.token[ADMIN]))


def _signed(team, *changes) -> list[dict]:
    """The admin's records on the team's head; the team's copy takes them."""
    made = []
    for kind, data in changes:
        made.append(team.record(kind, ADMIN, data))
        team.accept(made[-1])
    return made


def _removal(team, user_id, keys=None) -> list[dict]:
    return _signed(team, ("member.add", {"user_id": user_id, "role": "member", **(keys or tl.removal_keys(user_id))}),
                   ("member.remove", {"user_id": user_id}))


async def _with_carol_removed(client, db) -> Team:
    """A log of the admin and Bob; Carol's records are lost."""
    team = Team(db)
    genesis = team.genesis()
    team.accept(genesis)
    bob = team.add(BOB)
    team.accept(bob)
    assert (await _append(client, team, ADMIN, genesis, bob)).status_code == 200
    return team


def _logged(db) -> int:
    return len(db._storage["team_log"])


@pytest.mark.parametrize("says", ["active", "pending", "revoked", "no account"])
@pytest.mark.parametrize("how", [_append, _restore], ids=["append", "restore"])
@pytest.mark.asyncio
async def test_the_removal_is_taken_whatever_the_users_table_says(app_client, mock_db, says, how):  # noqa: F811
    team = await _with_carol_removed(app_client, mock_db)
    user_id = GONE if says == "no account" else CAROL
    if says != "no account":
        _row(mock_db, CAROL)["status"] = says
    pair = _removal(team, user_id)
    resp = await (how(app_client, team, ADMIN, *pair) if how is _append else how(app_client, team, *pair))
    assert resp.status_code == 200, resp.text
    assert _logged(mock_db) == 4
    if says != "no account":
        assert _row(mock_db, CAROL)["status"] == "revoked"


@pytest.mark.asyncio
async def test_a_member_removed_before_is_removed_again_on_the_logs_own_keys(app_client, mock_db):  # noqa: F811
    team = await _with_carol_removed(app_client, mock_db)
    keys = team.keys(CAROL)
    assert (await _append(app_client, team, ADMIN, *_removal(team, CAROL, keys))).status_code == 200
    _row(mock_db, CAROL).update(status="active", signing_pk=b"\x07" * 32)  # rotated in the part the log lost
    resp = await _append(app_client, team, ADMIN, *_removal(team, CAROL, keys))
    assert resp.status_code == 200, resp.text
    assert _row(mock_db, CAROL)["status"] == "revoked"


@pytest.mark.parametrize("case", ["alone", "not removed next", "somebody else removed next", "other keys"])
@pytest.mark.asyncio
async def test_nothing_else_is_taken_on_keys_the_account_does_not_hold(app_client, mock_db, case):  # noqa: F811
    team = await _with_carol_removed(app_client, mock_db)
    keys = tl.removal_keys(CAROL) if case != "other keys" else {"signing_pk": "ab" * 32, "encryption_pk": "cd" * 32}
    after = {"alone": [], "not removed next": [("folder.key", {"folder": FOLDER, "gen": 0, "dek_id": K1, "prev_dek_id": None})],
             "somebody else removed next": [("member.remove", {"user_id": BOB})],
             "other keys": [("member.remove", {"user_id": CAROL})]}[case]
    records = [team.record("member.add", ADMIN, {"user_id": CAROL, "role": "member", **keys})]
    if after:
        team.accept(records[0])
        records += [team.record(kind, ADMIN, data) for kind, data in after]
    resp = await _append(app_client, team, ADMIN, *records)
    assert resp.status_code == 400 and "current keys" in resp.text, resp.text
    resp = await _restore(app_client, team, *records)
    assert (resp.status_code == 200) == (case == "alone"), resp.text  # a part of a longer restore
    assert _logged(mock_db) == (3 if case == "alone" else 2)


@pytest.mark.parametrize("cut", [1, 2, 3, 4])
@pytest.mark.asyncio
async def test_a_restore_in_parts_brings_it_back(app_client, mock_db, cut):  # noqa: F811
    """The parts may end between the two records; Carol was let in again after."""
    team = await _with_carol_removed(app_client, mock_db)
    lost = [*_removal(team, CAROL), *_signed(
        team, ("member.add", {"user_id": CAROL, "role": "member", **team.keys(CAROL)}),
        ("member.remove", {"user_id": BOB}))]
    for part in (lost[:cut], lost[cut:]):
        if part:
            resp = await _restore(app_client, team, *part)
            assert resp.status_code == 200, resp.text
    assert _logged(mock_db) == 6 and _row(mock_db, CAROL)["status"] == "active"
