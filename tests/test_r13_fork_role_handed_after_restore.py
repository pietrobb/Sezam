"""d14-tl (TeamLogMachine, deep run SEZAM_STATEFUL_EXAMPLES=300 on 8ae294a):
the role handed to a member over a server that lost the admin's records.

The server was restored from a backup that lacked the admin's latest team
records (folder keys, a grant to m6, m6's removal), which the admin's device
A and the member m6 had pulled. The admin's device B, which never saw them,
handed the admin role to m6 on the restored log. m6's device then refused the
server's log for good: the records it had seen were "not on the server's
side (it follows once its author makes that change again)". The author, the
admin, made nothing again: it was no admin there any more (A set its lost
changes aside as not_admin). m6, the one admin, could neither sync nor hand
the role back: the team was locked (x1).

A device follows a fork without the lost records of an author who handed
the role away on the server's side while its own account is the admin at
the server's head (core/src/teamlog/fork.rs, tests/vectors/team_log_fork.json).
Any other device still waits (review 18c300f R16-H1).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sezam import teamlog as tl
from sezam.vault.team_log_local import TeamLogMismatch
from tests.team_log_fork_vectors import _base, _handover
from tests.team_log_vectors import A, B, C, F1, K
from tests.test_r16_fork_following import _device, _head

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


def _pulled() -> list[dict]:
    """What Bob's device pulled before the restore: the admin's folder key
    and a grant to Bob, both lost by the server."""
    return _base().key(F1, 0, K[1], None).access(F1, B, "read").records


def _two_admins():
    """The admin makes C and then Bob admin and steps down: two admins."""
    return _base().add("member.role", A, {"user_id": C.uid, "role": "admin"}).add(
        "member.role", A, {"user_id": B.uid, "role": "admin"}).add(
        "member.role", A, {"user_id": A.uid, "role": "member"})


def _hashes(device) -> list[str]:
    return [row["hash"] for row in device._db.fetchall("SELECT hash FROM team_log ORDER BY seq")]


def test_the_member_the_admin_handed_the_role_to_follows_the_restored_log(tmp_path: Path):
    served = _handover(_base(), to=B).records
    device = _device(tmp_path, B, _pulled(), served)
    try:
        state = device._sync_team_log(_head(served))
        assert tl.is_admin(state, B.uid)
        assert _hashes(device) == [tl.record_hash(r) for r in served]
        # Nothing of Bob's is made again: the admin's records stay its own.
        assert device.pending_team_changes() == []
    finally:
        device._db.close()


def test_the_role_handed_on_reaches_the_member_too(tmp_path: Path):
    """The chain of the state machine: the admin to C, C on to Bob."""
    served = _handover(_base(), to=C).add("member.role", C, {"user_id": B.uid, "role": "admin"}).add(
        "member.role", C, {"user_id": C.uid, "role": "member"}).records
    device = _device(tmp_path, B, _pulled(), served)
    try:
        assert tl.is_admin(device._sync_team_log(_head(served)), B.uid)
    finally:
        device._db.close()


@pytest.mark.parametrize("served", [
    pytest.param(lambda: _handover(_base(), to=C).records, id="another member has the role"),
    pytest.param(lambda: _handover(_base(), to=B).add("member.role", B, {"user_id": A.uid, "role": "admin"}).add(
        "member.role", B, {"user_id": B.uid, "role": "member"}).records, id="the role went back to the admin"),
    # Review 1: the log holds several admins; a grant taken back is no role.
    pytest.param(lambda: _two_admins().add("member.role", C, {"user_id": B.uid, "role": "member"}).records,
                 id="demoted after the grant"),
    pytest.param(lambda: _two_admins().add("member.role", C, {"user_id": B.uid, "role": "member"}).remove(
        B, by=C).records, id="removed after the grant"),
])
def test_a_device_the_role_is_not_with_still_waits(tmp_path: Path, served):
    served = served()
    device = _device(tmp_path, B, _pulled(), served)
    try:
        with pytest.raises(TeamLogMismatch, match="record 3 this device saw is not on the server's side"):
            device._sync_team_log(_head(served))
        assert _hashes(device) == [tl.record_hash(r) for r in _pulled()]
    finally:
        device._db.close()
