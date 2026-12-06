"""R12-INV2 (stateful-deep 47685226648 seed 79, red on b9fabba; capability run
892): the attacking test of RESTORE_EXCEPTIONS E8. A restore takes records of
an account the server has revoked since (honest ones look the same), but a
member holding such an ex-admin's identity key still cannot make itself admin
through a restore; only the server's admin's upload is taken, and it ends with
the revoked account removed, as the server's rows already have it."""
import copy

import pytest

import tests.test_inv2_restore_within_append as T
from sezam import teamlog

IDS = T.IDS


def _a_handed_over_and_was_removed():
    """A founds the team, adds B and C, hands admin to B; B removes A. The
    server then loses its log (users current: A revoked, B admin)."""
    h = T.Honest(T.Keys())
    for name in ("B", "C"):
        assert h._commit("A", [("member.add", "A", {
            "user_id": IDS[name], "signing_pk": h.current(name).pk,
            "encryption_pk": h.current(name).enc, "role": "member"})])
    prefix = len(h.records)
    assert h._commit("A", [("member.role", "A", {"user_id": IDS["B"], "role": "admin"}),
                           ("member.role", "A", {"user_id": IDS["A"], "role": "member"})])
    assert h._commit("B", [("member.remove", "B", {"user_id": IDS["A"]})])
    storage = copy.deepcopy(h.snapshots[-1][1])
    storage["team_log"] = []
    assert next(u for u in storage["users"] if u["id"] == IDS["A"])["status"] == "revoked"
    return h, prefix, storage


def _signed_by_a(h, prefix: int, changes: list) -> list:
    """Records signed with A's (stolen) key on top of the log while A was admin."""
    state, records = teamlog.replay(h.records[:prefix]), []
    for kind, data in changes:
        record = teamlog.sign_record(teamlog.next_body(state, kind, IDS["A"], data), h.current("A").sk)
        state = teamlog.replay([record], state)
        records.append(record)
    return records


def _admins(db) -> list[str]:
    rows = sorted(db._storage["team_log"], key=lambda r: r["seq"])
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in rows])
    return sorted(T.NAME_OF[uid] for uid, m in state.members.items() if m.active and m.role == "admin")


@pytest.mark.parametrize("remove_a", [True, False])
def test_a_member_with_a_revoked_admins_key_cannot_restore_itself_to_admin(remove_a):
    h, prefix, storage = _a_handed_over_and_was_removed()
    changes = [("member.role", {"user_id": IDS["C"], "role": "admin"}),
               ("member.remove", {"user_id": IDS["B"]})]
    if remove_a:
        changes.append(("member.remove", {"user_id": IDS["A"]}))
    forged = _signed_by_a(h, prefix, changes)
    T.REFUSALS.clear()
    assert not T.append(T._db(storage), forged, IDS["A"])  # the main path: A cannot sign in
    T.REFUSED.clear()
    assert not T.restore(T._db(storage), h.records[:prefix] + forged, IDS["C"])
    assert T.REFUSED, "refused for a reason the server names"


def test_the_admins_restore_of_a_revoked_authors_records_ends_where_the_rows_are():
    h, prefix, storage = _a_handed_over_and_was_removed()
    forged = _signed_by_a(h, prefix, [("member.role", {"user_id": IDS["B"], "role": "admin"}),
                                      ("member.remove", {"user_id": IDS["A"]})])
    db = T._db(storage)
    T.REFUSED.clear()
    assert T.restore(db, h.records[:prefix] + forged, IDS["B"]), T.REFUSED
    assert _admins(db) == ["B"]  # B is the admin the server's rows already name
    assert next(u for u in db._storage["users"] if u["id"] == IDS["A"])["status"] == "revoked"
    # E8 in the oracle: the same upload passes the normal-path check
    assert not T.NormalPath(storage, "B", "A", (h.current("A"),)).takes(h.records, h.records[:prefix] + forged)
