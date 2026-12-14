"""Review 1 of d14-tl: a member of a third account that pulled the admin's
records a server restore lost.

The server was restored from a backup that lacked the admin's latest team
records (a folder key and a grant to C), which C's device had pulled. The
admin's other device, which never saw them, handed the admin role to Bob on
the restored log. C's device refused that log: a lost change of another
account "follows once its author makes that change again". The author never
does when (1) the role stays with Bob (a hand-over for good) or (2) the role
went back to it but its user discarded the changes set aside meanwhile (the
way out its own pending state names). C waited for good, and its message
named a way out that did not exist (x1: a member locked out after a restore
and a hand-over).

A third device cannot tell this from review 18c300f R16-H1 (the server
serves a hand-over the admin saw refused in place of a removal) by the log:
same author, same base head. Only its user can, by asking the author. The
way out the refusal and the pending state name: 'sezam team-log follow-server
FINGERPRINT', with the fingerprint of the admin at the server's head the
user compared out of band. Only the lost records of other accounts named
then are given up (core/src/teamlog/fork.rs ``given_up``); the device then
follows and syncs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sezam import teamlog as tl
from sezam.crypto.keys import compute_fingerprint
from sezam.vault.team_log_local import TeamLogMismatch
from tests.team_log_fork_vectors import _base, _handover
from tests.team_log_vectors import A, B, C, F1, K
from tests.test_r16_fork_following import _Device, _device, _head

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


HEAD_ADMIN_DEVICE = "with the one that admin's own device shows ('sezam fingerprint' run on that admin's device"


def _fingerprint(actor) -> str:
    return compute_fingerprint(bytes.fromhex(actor.spk), bytes.fromhex(actor.epk))


def _pulled() -> list[dict]:
    """What C's device pulled before the restore: the admin's folder key and
    a grant to C, both lost by the server."""
    return _base().key(F1, 0, K[1], None).access(F1, C, "read").records


def _kept() -> list[dict]:
    """(1) The admin's other device handed the role to Bob for good."""
    return _handover(_base(), to=B).records


def _back() -> list[dict]:
    """(2) Bob handed the role back; the admin's user had discarded the
    changes set aside meanwhile, so nothing makes them again."""
    return _handover(_base(), to=B).add("member.role", B, {"user_id": A.uid, "role": "admin"}).add(
        "member.role", B, {"user_id": B.uid, "role": "member"}).records


class _Served(_Device):
    """The fake server answers the pull's head too, as /api/team-log does."""

    def _request(self, method, path, body=None, auth=False):
        return {**super()._request(method, path, body, auth), "head": _head(self._served)}


def _member(tmp_path: Path, served: list[dict]) -> _Served:
    device = _device(tmp_path, C, _pulled(), served)
    device.__class__ = _Served
    return device


def _hashes(device) -> list[str]:
    return [row["hash"] for row in device._db.fetchall("SELECT hash FROM team_log ORDER BY seq")]


@pytest.mark.parametrize("served, admin", [
    pytest.param(_kept, B, id="the role stays with Bob"),
    pytest.param(_back, A, id="the role went back, the author discarded the changes"),
])
def test_the_third_member_takes_the_named_way_out_and_follows(tmp_path: Path, served, admin):
    served = served()
    device = _member(tmp_path, served)
    try:
        with pytest.raises(TeamLogMismatch) as refused:
            device._sync_team_log(_head(served))
        message = str(refused.value)
        # The refusal names a way out the user can take, and whose fingerprint.
        assert "'sezam team-log follow-server FINGERPRINT'" in message, message
        assert f"{admin.uid} ({_fingerprint(admin)})" in message, message
        # Review 2: compared with the head admin's own device, not the author's
        # (in a hand-over for good the author's fingerprint is refused below).
        assert HEAD_ADMIN_DEVICE in message, message
        assert "the one their device shows" not in message, message

        from sezam.vault import team_log_fork

        # The pending state names it too, until the device follows.
        assert "follow-server" in (team_log_fork.fork_wait(device._db) or ""), team_log_fork.fork_wait(device._db)
        gone = team_log_fork.follow_server(device, _fingerprint(admin))
        assert sorted(gone) == sorted(tl.record_hash(r) for r in _pulled()[3:])
        assert _hashes(device) == [tl.record_hash(r) for r in served]
        assert team_log_fork.fork_wait(device._db) is None
        # Synced: the next pull follows the server as any other.
        assert device._sync_team_log(_head(served)).head_hash == _head(served)["hash"]
    finally:
        device._db.close()


def test_a_fingerprint_that_is_not_the_head_admins_gives_nothing_up(tmp_path: Path):
    """The author (no admin at the head) or the device's own key is no
    confirmation: nothing is given up, the device still waits."""
    from sezam.vault import team_log_fork

    served = _kept()
    device = _member(tmp_path, served)
    try:
        for wrong in (_fingerprint(A), _fingerprint(C)):
            with pytest.raises(ValueError, match="not the one of the admin at the server's head"):
                team_log_fork.follow_server(device, wrong)
        assert team_log_fork.given_up(device._db) == set()
        assert _hashes(device) == [tl.record_hash(r) for r in _pulled()]
        with pytest.raises(TeamLogMismatch, match="record 3 this device saw is not on the server's side"):
            device._sync_team_log(_head(served))
    finally:
        device._db.close()


def test_only_the_records_given_up_are_followed_without(tmp_path: Path):
    """What was given up names records, not authors: a later fork that loses
    another change of the same author waits again (R16-H1 stays closed for
    everything the user did not decide)."""
    from sezam.vault import team_log_fork

    served = _kept()
    device = _member(tmp_path, served)
    try:
        team_log_fork.follow_server(device, _fingerprint(B))
        # Bob, the admin now, grants C the folder again; C pulls it. The
        # server is then restored to before that grant, and another change
        # of Bob's lands there instead.
        again = _handover(_base(), to=B).key(F1, 0, K[1], None, by=B).access(F1, C, "read", by=B)
        device._served = again.records
        assert device._sync_team_log(_head(again.records)).head_seq == again.state.head_seq
        other = _handover(_base(), to=B).key(F1, 0, K[1], None, by=B).access(F1, A, "read", by=B).records
        device._served = other
        with pytest.raises(TeamLogMismatch, match="record 6 this device saw is not on the server's side"):
            device._sync_team_log(_head(other))
    finally:
        device._db.close()


def test_the_core_follows_only_with_the_records_named():
    lost, theirs = _pulled()[3:], _kept()[3:]
    hashes = {tl.record_hash(r) for r in lost}
    held = (C.spk, C.epk)
    assert tl.fork_refusal(lost, theirs, C.uid, held, frozenset())[0] is not None
    assert tl.fork_refusal(lost, theirs, C.uid, held, frozenset(), sorted(hashes)) == (None, [])
    # One of the two named is not enough.
    one = sorted(hashes)[:1]
    assert tl.fork_refusal(lost, theirs, C.uid, held, frozenset(), one)[0] is not None
