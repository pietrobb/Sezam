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


REVOKED_AUTHOR = "an account revoked here"


@pytest.mark.parametrize("kept", [False, True], ids=["log_lost", "prefix_kept"])
@pytest.mark.parametrize("changes", [
    [("member.role", {"user_id": IDS["C"], "role": "admin"}), ("member.remove", {"user_id": IDS["B"]}),
     ("member.remove", {"user_id": IDS["A"]})],
    [("member.role", {"user_id": IDS["C"], "role": "admin"}), ("member.remove", {"user_id": IDS["B"]})],
    [("member.role", {"user_id": IDS["C"], "role": "admin"}), ("member.role", {"user_id": IDS["A"], "role": "member"})],
], ids=["remove_b_and_a", "remove_b", "demote_a"])
def test_a_member_with_a_revoked_admins_key_cannot_restore_itself_to_admin(changes, kept):
    """Capability run 895: with the prefix kept (A still the admin in the log
    the server holds, its rows newer: A revoked, B the admin) no genesis is
    uploaded, so the founder check never ran and C became the admin."""
    h, prefix, storage = _a_handed_over_and_was_removed()
    if kept:
        storage["team_log"] = copy.deepcopy(next(s for n, s in h.snapshots if n == prefix)["team_log"])
    forged = _signed_by_a(h, prefix, changes)
    T.REFUSALS.clear()
    assert not T.append(T._db(storage), forged, IDS["A"])  # the main path: A cannot sign in
    T.REFUSED.clear()
    upload = forged if kept else h.records[:prefix] + forged
    db = T._db(storage)
    assert not T.restore(db, upload, IDS["C"]), _admins(db)
    assert len(T.REFUSED) == 1
    # A still the admin with C after it: the one-admin rule at the author's change comes first
    two_admins = not any(kind == "member.role" and data["user_id"] == IDS["A"] or
                         kind == "member.remove" and data["user_id"] == IDS["A"] for kind, data in changes)
    expected = "more than one admin" if two_admins else REVOKED_AUTHOR
    assert expected in T.REFUSED[0]["message"], T.REFUSED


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


def _prefix_kept_with_newer_rows():
    h, prefix, storage = _a_handed_over_and_was_removed()
    storage["team_log"] = copy.deepcopy(next(s for n, s in h.snapshots if n == prefix)["team_log"])
    return h, prefix, storage


def test_the_admin_puts_back_the_log_lost_from_a_handover_on():
    """Capability run 1001 (SM26a/R19: the server loses the log from a record
    on and keeps its rows): the log held names the revoked A the admin, the
    rows (one moment of the log, each written with its record) name B. B's
    upload of the honest tail ends where the rows are: taken, B the admin.
    Member C's upload of the same records is not B's word: refused."""
    h, prefix, storage = _prefix_kept_with_newer_rows()
    tail = h.records[prefix:]
    T.REFUSED.clear()
    db = T._db(storage)
    assert not T.restore(db, tail, IDS["C"])
    assert REVOKED_AUTHOR in T.REFUSED[0]["message"], T.REFUSED
    assert _admins(db) == ["A"]
    T.REFUSED.clear()
    assert T.restore(db, tail, IDS["B"]), T.REFUSED
    assert _admins(db) == ["B"]
    assert next(u for u in db._storage["users"] if u["id"] == IDS["A"])["status"] == "revoked"
    # the team works on: B, the admin, removes C on the main path
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in sorted(db._storage["team_log"], key=lambda r: r["seq"])])
    remove = teamlog.sign_record(teamlog.next_body(state, "member.remove", IDS["B"], {"user_id": IDS["C"]}),
                                 h.current("B").sk)
    T.REFUSALS.clear()
    assert T.append(db, [remove], IDS["B"]), T.REFUSALS
    assert next(u for u in db._storage["users"] if u["id"] == IDS["C"])["status"] == "revoked"


@pytest.mark.parametrize("rows", [
    {"B": ("active", 1), "C": ("active", 1)},   # two admins: no moment of a log
    {"B": ("active", 0), "C": ("active", 1)},   # B still a member: the forgery removes it
    {"B": ("revoked", 0), "C": ("active", 0)},  # C the admin by the forgery only
], ids=["b_and_c_admin", "b_left_a_member", "c_not_admin_by_row"])
def test_a_stale_row_does_not_vouch_for_a_forged_end(rows):
    """Run 1001's way back is not run 907's hole: C forges A's records making
    itself the admin and removing B and A. Where C's row says admin while
    another row disagrees with that end, the rows are no moment the forged log
    ends at: refused."""
    h, prefix, storage = _prefix_kept_with_newer_rows()
    for user in storage["users"]:
        name = T.NAME_OF[user["id"]]
        if name in rows:
            user["status"], user["is_admin"] = rows[name]
    forged = _signed_by_a(h, prefix, [
        ("member.role", {"user_id": IDS["C"], "role": "admin"}), ("member.remove", {"user_id": IDS["B"]}),
        ("member.remove", {"user_id": IDS["A"]})])
    db = T._db(storage)
    T.REFUSED.clear()
    assert not T.restore(db, forged, IDS["C"]), _admins(db)
    assert REVOKED_AUTHOR in T.REFUSED[0]["message"], T.REFUSED
    assert _admins(db) == ["A"]


@pytest.mark.parametrize("stale", [("B", "C")], ids=["b_and_c"])
def test_a_stale_admin_row_does_not_let_a_revoked_admins_key_make_a_member_admin(stale):
    """Capability run 907: C's users row says admin (older than the log this
    server holds, run 453), the held log names A. C forges A's records making
    itself the admin: refused, as the core's INV-1 rule answers. Rows naming
    C alone the admin are no stale row but a moment where C was the admin
    (run 1016): test_rows_naming_c_the_admin_are_run_1001_with_b_and_c_swapped."""
    h, prefix, storage = _prefix_kept_with_newer_rows()
    for user in storage["users"]:
        user["is_admin"] = int(T.NAME_OF[user["id"]] in stale)
    forged = _signed_by_a(h, prefix, [
        ("member.role", {"user_id": IDS["C"], "role": "admin"}), ("member.remove", {"user_id": IDS["B"]}),
        ("member.remove", {"user_id": IDS["A"]})])
    held = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in sorted(storage["team_log"], key=lambda r: r["seq"])])
    restored = teamlog.replay(forged, held)
    rows = {uid: next(((u["status"], u["is_admin"]) for u in storage["users"] if u["id"] == uid), None)
            for uid in restored.members}
    from server.app import team_log
    assert team_log.revoked_author_refusal(("active", 1), held, restored, rows, IDS["C"], [IDS["A"]]) == IDS["A"]
    db = T._db(storage)
    T.REFUSED.clear()
    assert not T.restore(db, forged, IDS["C"]), _admins(db)
    assert REVOKED_AUTHOR in T.REFUSED[0]["message"], T.REFUSED
    assert _admins(db) == ["A"]
    # the same row with no log held: the row decides (INV-1, no log names anyone)
    assert team_log.revoked_author_refusal(("active", 1), teamlog.TeamState(), restored, rows, IDS["C"],
                                           [IDS["A"]]) is None


def test_rows_naming_c_the_admin_are_run_1001_with_b_and_c_swapped():
    """Capability run 1016: the held log names A (B and C two members A added
    alike); the rows say A revoked, B a member, C the admin. The server writes
    is_admin and status only with the log record that sets them
    (_apply_to_users in an append; a registration before any log; a rejoin
    from the held log), so these rows are a moment of the team's log where C
    was the admin and A removed: run 1001's rows with B and C swapped. The
    restored tail that ends there is taken from C, as B's is in run 1001,
    whoever signed A's records: the server holds nothing else that tells them
    apart, and it gives C no more than the rows already say. From B, or onto
    run 1001's rows: refused."""
    from server.app import team_log
    h, prefix, storage = _prefix_kept_with_newer_rows()
    for user in storage["users"]:
        user["is_admin"] = int(T.NAME_OF[user["id"]] == "C")
    held = teamlog.replay([{"body": r["body"], "sig": r["sig"]}
                           for r in sorted(storage["team_log"], key=lambda r: r["seq"])])
    # A hands over to C and steps down, C removes A (an honest history) ...
    handed = _signed_by_a(h, prefix, [("member.role", {"user_id": IDS["C"], "role": "admin"}),
                                      ("member.role", {"user_id": IDS["A"], "role": "member"})])
    state = teamlog.replay(handed, held)
    honest = handed + [teamlog.sign_record(
        teamlog.next_body(state, "member.remove", IDS["C"], {"user_id": IDS["A"]}), h.current("C").sk)]
    # ... and run 1016's forgery, A's key alone, ends at the same members
    forged = _signed_by_a(h, prefix, [("member.role", {"user_id": IDS["C"], "role": "admin"}),
                                      ("member.remove", {"user_id": IDS["A"]})])
    for upload in (honest, forged):
        restored = teamlog.replay(upload, held)
        rows = {uid: next(((u["status"], u["is_admin"]) for u in storage["users"] if u["id"] == uid), None)
                for uid in restored.members}
        assert team_log.revoked_author_refusal(("active", 1), held, restored, rows, IDS["C"], [IDS["A"]]) is None
        assert team_log.revoked_author_refusal(("active", 0), held, restored, rows, IDS["B"],
                                               [IDS["A"]]) == IDS["A"]
        db = T._db(copy.deepcopy(storage))
        T.REFUSED.clear()
        assert T.restore(db, upload, IDS["C"]), T.REFUSED
        assert _admins(db) == ["C"]  # the admin every row already names
    # run 1001's own rows (B the admin): the same upload from C is refused
    _, _, theirs = _prefix_kept_with_newer_rows()
    db = T._db(theirs)
    T.REFUSED.clear()
    assert not T.restore(db, forged, IDS["C"])
    assert REVOKED_AUTHOR in T.REFUSED[0]["message"], T.REFUSED
    assert _admins(db) == ["A"]
