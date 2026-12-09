"""Builds tests/vectors/server_rules.json (review 11 R11-P2-1c,
core/src/server.rs): the server's decisions the core now makes.

* restored_keys: INV-2 for one member a restored team log names
  (server/app/team_log.py _refuse_restored_keys with _own_rotations and
  _after): None, "keys" or "admin_only";
* uploader_admin: the uploader of a restore is the team admin here
  (_uploader_team_admin), on real signed logs of tests/team_log_trust_vectors;
* revoked_author: the revoked author whose records a restore refuses
  (_refuse_revoked_authors, R12-INV2), on the same logs;
* tree_owner: whose personal tree holds a folder
  (server/app/personal_tree.py tree_owner).

The expected answers are the server's rule on 7db7425, copied below with the
database taken out. Run ``python -m tests.server_rule_vectors`` to write the
file; never regenerate it to make the server pass.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Optional

from sezam import teamlog
from tests.team_log_trust_vectors import B, F, _enc, _logs, _pk

VECTORS_PATH = Path(__file__).parent / "vectors" / "server_rules.json"

M = "01JF00000000000000000000MM"
X = "01JF000000000000000000000X"
MAX_DEPTH = 64


# -- the server's rule on 7db7425 ---------------------------------------------

def _own_rotations(before_member, bodies, step_admin, member_id):
    current = (before_member["signing_pk"], before_member["encryption_pk"]) if before_member else None
    admin = bool(before_member and before_member["admin"])
    keys, rotated = set(), {}
    left = (set(), {}, False)
    for body, step in zip(bodies, step_admin):
        data = body["data"]
        if data.get("user_id") != member_id:
            continue
        admin = admin or step
        if body["type"] == "member.remove":
            left = (keys | left[0], {**left[1], **rotated}, admin or left[2])
            keys, rotated, admin = set(), {}, False
            continue
        if body["type"] in ("genesis", "member.add"):
            current = (data["signing_pk"], data["encryption_pk"])
        elif body["type"] == "member.keys":
            new = (data["signing_pk"], data["encryption_pk"])
            rotated[current] = new
            current = new
        else:
            continue
        keys.add(current)
    if left[2] or not keys:
        keys = keys | left[0]
    return keys, {**left[1], **rotated}


def _after(rotated, start):
    chain, seen = [], {start}
    while start in rotated and rotated[start] not in seen:
        start = rotated[start]
        seen.add(start)
        chain.append(start)
    return chain


def _restored_keys(member_id, before, bodies, step_admin, account, current_keys, current_active, locked,
                   uploader_team_admin) -> Optional[str]:
    if account is None:
        return None
    if locked and current_active and not account["active"]:
        return "keys"
    keys, rotated = _own_rotations(before, bodies, step_admin, member_id)
    if account["signing_pk"] is None or account["encryption_pk"] is None:
        return "keys"
    acc = (account["signing_pk"], account["encryption_pk"])
    later = _after(rotated, acc)
    linked = {acc, *later} | {k for k in keys if acc in _after(rotated, k)}
    if not keys <= linked or tuple(current_keys) not in {acc, *later}:
        return "keys"
    if later and not uploader_team_admin:
        return "admin_only"
    return None


def _is_admin(team: dict, user_id: str) -> bool:
    m = team["members"].get(user_id)
    return m is not None and m["active"] and m["role"] == "admin"


def _uploader_admin(uploader, user_id, before, current) -> bool:
    active = uploader is not None and uploader["active"]
    held = before if before is not None and before["members"] else current
    by_held = _is_admin(held, user_id) if held["members"] else bool(uploader and uploader["cached_admin"])
    return active and (by_held or _is_admin(current, user_id))


def _revoked_author(uploader, user_id, before, current, rows, revoked_authors) -> Optional[str]:
    # R12-INV2 (capability runs 895, 907): the admin here by the held log
    # (INV-1), by the users row only when no log names anyone.
    held = before if before is not None and before["members"] else None
    admin_here = uploader is not None and uploader["active"] and (
        _is_admin(held, user_id) if held is not None else uploader["cached_admin"])
    # Run 1001: or the restored log ends where every row of its members is.
    agree = all(rows.get(uid) is not None
                and (rows[uid]["status"] != "revoked") == m["active"]
                and rows[uid]["cached_admin"] == (m["active"] and m["role"] == "admin")
                for uid, m in current["members"].items())
    where_the_rows_are = (uploader is not None and uploader["active"] and uploader["cached_admin"]
                          and _is_admin(current, user_id) and agree
                          and all(a in current["members"] and not current["members"][a]["active"]
                                  for a in revoked_authors))
    return None if admin_here or where_the_rows_are or not revoked_authors else min(revoked_authors)


def _rows(current: dict, user_id: str, variant: str) -> dict:
    """The users rows of ``current``'s members: as the log ends ("agree"), one
    missing, or another member's admin flag or status older than the rest."""
    rows = {uid: {"status": "active" if m["active"] else "revoked",
                  "cached_admin": m["active"] and m["role"] == "admin"}
            for uid, m in sorted(current["members"].items())}
    other = next((uid for uid in rows if uid != user_id), user_id)
    if variant == "missing":
        rows[other] = None
    elif variant == "stale_admin":
        rows[other]["cached_admin"] = not rows[other]["cached_admin"]
    elif variant == "stale_status":
        rows[other]["status"] = "active" if rows[other]["status"] == "revoked" else "revoked"
    return rows


def _tree_owner(node_id, nodes, ever_admin):
    current = node_id
    for _ in range(MAX_DEPTH):
        if current is None:
            return None
        row = nodes.get(current)
        if row is None:
            return None
        owner, parent = row
        if parent is None:
            return owner if not ever_admin.get(owner, True) else None
        current = parent
    return None


# -- cases ---------------------------------------------------------------------

def _keys(n: int) -> list[str]:
    return [_pk(n), _enc(n)]


def _restored_cases() -> list[dict]:
    rnd = random.Random(1102)
    cases = []
    kinds = ["genesis", "member.add", "member.keys", "member.keys", "member.remove", "member.role"]
    while len(cases) < 400:
        bodies, given = [], None
        for _ in range(rnd.randint(0, 7)):
            kind = rnd.choice(kinds)
            user = M if rnd.random() < 0.8 else X
            data = {"user_id": user}
            if kind != "member.remove":
                k = _keys(rnd.randint(1, 5))
                data.update(signing_pk=k[0], encryption_pk=k[1])
                if user == M and kind != "member.role":
                    given = k
            bodies.append({"type": kind, "data": data})
        step_admin = [rnd.random() < 0.3 for _ in bodies]
        before = None if rnd.random() < 0.3 else {
            "signing_pk": (k := _keys(rnd.randint(1, 5)))[0], "encryption_pk": k[1], "admin": rnd.random() < 0.3}
        roll = rnd.random()
        account = None if roll < 0.1 else {
            "active": rnd.random() < 0.85,
            **({"signing_pk": None, "encryption_pk": None} if roll < 0.15 else
               dict(zip(("signing_pk", "encryption_pk"), _keys(rnd.randint(1, 5))))),
        }
        current = given if given is not None and rnd.random() < 0.7 else _keys(rnd.randint(1, 5))
        case = {
            "member_id": M, "before": before, "bodies": bodies, "step_admin": step_admin,
            "account": account, "current_keys": current, "current_active": rnd.random() < 0.8,
            "locked": rnd.random() < 0.5, "uploader_team_admin": rnd.random() < 0.5,
        }
        case["expect"] = _restored_keys(**case)
        case["name"] = f"restored_{len(cases):03d}"
        cases.append(case)
    cases += _restored_scenarios()
    # Each answer and each rule shows up (a vector set of one answer tests nothing).
    assert {c["expect"] for c in cases} == {None, "keys", "admin_only"}
    return cases


def _restored_scenarios() -> list[dict]:
    """The cases the server's tests name (capability run 277, review c78fd19
    #2, e443cbc H1/H3/P2), each with and without the team admin uploading."""
    def keys(n):
        return {"type": "member.keys", "data": {"user_id": M, "signing_pk": _pk(n), "encryption_pk": _enc(n)}}

    def add(n):
        return {"type": "member.add", "data": {"user_id": M, "signing_pk": _pk(n), "encryption_pk": _enc(n)}}

    remove = {"type": "member.remove", "data": {"user_id": M}}
    before1 = {"signing_pk": _pk(1), "encryption_pk": _enc(1), "admin": False}
    admin1 = {**before1, "admin": True}
    scenarios = {
        "lost_rotation": (before1, [keys(2)], 1, 2),
        "two_lost_rotations": (before1, [keys(2), keys(3)], 1, 3),
        "account_already_rotated": (before1, [keys(2)], 2, 2),
        "rotation_cycle": (before1, [keys(2), keys(1), keys(2)], 1, 2),
        "rotation_back_and_forth": (before1, [keys(2), keys(1)], 1, 1),
        "readded_on_foreign_keys": (before1, [remove, add(3)], 1, 3),
        "readded_on_its_keys": (before1, [remove, add(1)], 1, 1),
        "readded_then_rotated": (before1, [remove, add(1), keys(4)], 1, 4),
        "left_as_admin_then_readded": (admin1, [keys(2), remove, add(2)], 2, 2),
        "left_as_member_then_readded": (before1, [keys(2), remove, add(2)], 2, 2),
        "upload_ends_with_it_gone": (before1, [keys(2), remove], 1, 2),
        "rotated_before_removed_restored_behind": (before1, [keys(2), remove, add(2)], 1, 2),
        "current_not_linked": (before1, [keys(2)], 1, 5),
        "genesis_on_foreign_keys": (None, [{"type": "genesis", "data": {
            "user_id": M, "signing_pk": _pk(3), "encryption_pk": _enc(3)}}], 1, 3),
    }
    cases = []
    for name, (before, bodies, account, current) in scenarios.items():
        for admin_steps in (False, True):
            for uploader_team_admin in (False, True):
                for locked, active in ((False, True), (True, True), (True, False)):
                    case = {
                        "member_id": M, "before": before, "bodies": bodies,
                        "step_admin": [admin_steps] * len(bodies),
                        "account": {"active": active, "signing_pk": _pk(account), "encryption_pk": _enc(account)},
                        "current_keys": _keys(current), "current_active": True, "locked": locked,
                        "uploader_team_admin": uploader_team_admin,
                    }
                    case["expect"] = _restored_keys(**case)
                    case["name"] = (f"{name}__{'admin_steps' if admin_steps else 'member_steps'}__"
                                    f"{'by_admin' if uploader_team_admin else 'by_member'}__"
                                    f"{'locked' if locked else 'unlocked'}__{'active' if active else 'disabled'}")
                    cases.append(case)
    return cases


def _teams() -> dict[str, dict]:
    logs = _logs()
    out = {name: logs[name].state.to_core() for name in (
        "genesis", "member_added", "founder_removed", "readded_under_a_foreign_key", "relinked_rotated")}
    out["empty"] = teamlog.TeamState().to_core()
    return out


def _uploader_cases(teams: dict[str, dict]) -> list[dict]:
    cases = []
    uploaders = {
        "none": None,
        "active_admin": {"active": True, "cached_admin": True},
        "active_member": {"active": True, "cached_admin": False},
        "disabled_admin": {"active": False, "cached_admin": True},
        "disabled_member": {"active": False, "cached_admin": False},
    }
    for before in (None, "empty", "genesis", "member_added", "founder_removed", "relinked_rotated"):
        for current in ("genesis", "member_added", "founder_removed", "readded_under_a_foreign_key",
                        "relinked_rotated"):
            for user in (F, B, X):
                for up_name, up in uploaders.items():
                    case = {"name": f"{before}__{current}__{user[-1]}__{up_name}", "uploader": up,
                            "user_id": user, "before": before, "current": current}
                    case["expect"] = _uploader_admin(
                        up, user, teams[before] if before is not None else None, teams[current])
                    cases.append(case)
    assert {c["expect"] for c in cases} == {True, False}
    return cases


def _revoked_author_cases(teams: dict[str, dict]) -> list[dict]:
    """Each held log with each uploader row, including a row older than the
    log (capability run 907: cached_admin set for an account the held log
    names a member, or not at all)."""
    cases = []
    uploaders = {
        "none": None,
        "active_cached_admin": {"active": True, "cached_admin": True},
        "active_cached_member": {"active": True, "cached_admin": False},
        "disabled_cached_admin": {"active": False, "cached_admin": True},
        "revoked_cached_member": {"active": False, "cached_admin": False},
    }
    for before in (None, "empty", "genesis", "member_added", "founder_removed", "relinked_rotated"):
        for current in ("founder_removed", "relinked_rotated"):
            for user in (F, B, X):
                for up_name, up in uploaders.items():
                    for revoked_name, revoked in (("none", []), ("one", [F]), ("two", [X, B])):
                        for variant in ("agree", "missing", "stale_admin", "stale_status"):
                            case = {"name": f"{before}__{current}__{user[-1]}__{up_name}__revoked_{revoked_name}"
                                            f"__rows_{variant}",
                                    "uploader": up, "user_id": user, "before": before, "current": current,
                                    "rows": _rows(teams[current], user, variant), "revoked_authors": revoked}
                            case["expect"] = _revoked_author(
                                up, user, teams[before] if before is not None else None, teams[current],
                                case["rows"], revoked)
                            cases.append(case)
    # The held log names F a member (relinked_rotated) or X nobody (genesis).
    stale = [c for c in cases if (c["before"], c["user_id"]) in (("relinked_rotated", F), ("genesis", X))
             and c["uploader"] == uploaders["active_cached_admin"] and c["revoked_authors"]]
    assert len(stale) == 32 and all(c["expect"] is not None for c in stale), "a stale admin row is refused"
    # Run 1001: the held log names the revoked F; the restored log ends with F
    # removed and B the admin, as every row says: B's upload is taken; with any
    # row disagreeing, or from anyone else, refused.
    lost_tail = [c for c in cases if c["before"] == "genesis" and c["current"] == "founder_removed"
                 and c["revoked_authors"] == [F] and c["uploader"] == uploaders["active_cached_admin"]]
    assert {(c["user_id"], c["name"].rsplit("__", 1)[1], c["expect"]) for c in lost_tail} == {
        (B, "rows_agree", None), (B, "rows_missing", F), (B, "rows_stale_admin", F), (B, "rows_stale_status", F),
        (F, "rows_agree", None), (F, "rows_missing", None), (F, "rows_stale_admin", None),
        (F, "rows_stale_status", None),  # F is the admin the held log names
        (X, "rows_agree", F), (X, "rows_missing", F), (X, "rows_stale_admin", F), (X, "rows_stale_status", F),
    }, "the admin by the rows puts back the lost tail only where every row agrees"
    assert {c["expect"] for c in cases} == {None, F, B}
    return cases


def _chain(length: int, owner: str, prefix: str) -> dict:
    ids = [f"{prefix}{i:03d}" for i in range(length)]
    return {nid: [owner, ids[i + 1] if i + 1 < length else None] for i, nid in enumerate(ids)}


def _tree_cases() -> list[dict]:
    cases = []

    def add(name, node_id, nodes, ever_admin):
        # Review 12 of d70aba5: the core refuses a folder not read or an owner
        # not asked about; the input is what the server reads (personal_tree.
        # tree_owner): a folder it found nothing for is null, an owner it did
        # not ask about is "ever the admin" (its own default).
        nodes, asked, current = dict(nodes), {}, node_id
        while current is not None and len(asked) < MAX_DEPTH and current not in asked:
            row = nodes.setdefault(current, None)
            asked[current] = row
            if row is None:
                break
            current = row[1]
        tops = {row[0] for row in asked.values() if row is not None and row[1] is None}
        ever_admin = {**{owner: True for owner in tops}, **ever_admin}
        case = {"name": name, "node_id": node_id, "nodes": nodes, "ever_admin": ever_admin}
        case["expect"] = _tree_owner(node_id, nodes, ever_admin)
        cases.append(case)

    for length in (1, 2, 3, 63, 64, 65, 70):
        nodes = _chain(length, M, "n")
        for admin_name, ever in (("member", {M: False}), ("admin", {M: True}), ("unasked", {})):
            add(f"chain_{length}__{admin_name}", "n000", nodes, ever)
            add(f"chain_{length}__{admin_name}__from_the_top", f"n{length - 1:03d}", nodes, ever)
    add("no_node", None, {}, {})
    add("missing_folder", "n000", {"n000": [M, "n001"], "n001": None}, {M: False})
    add("unread_parent", "n000", {"n000": [M, "n001"]}, {M: False})
    add("unknown_start", "zz", _chain(2, M, "n"), {M: False})
    add("cycle_of_two", "n000", {"n000": [M, "n001"], "n001": [M, "n000"]}, {M: False})
    add("self_parent", "n000", {"n000": [M, "n000"]}, {M: False})
    add("cycle_above", "n000", {"n000": [M, "n001"], "n001": [M, "n002"], "n002": [M, "n001"]}, {M: False})
    mixed = {"n000": [X, "n001"], "n001": [B, "n002"], "n002": [M, None]}
    for ever in ({M: False}, {M: True}, {M: False, X: True, B: True}, {X: False, B: False}):
        add(f"mixed_owners__{'_'.join(f'{k[-1]}{int(v)}' for k, v in sorted(ever.items()))}", "n000", mixed,
            ever)
    assert {c["expect"] for c in cases} >= {None, M}
    return cases


# -- review 12 P2-6: the server's rule on d70aba5 (sync.py _is_below and
# _require_vouched, the database and the Ed25519 check taken out) ------------

MAX_MOVE_CHECK_DEPTH = 1024


def _is_below(node_id, ancestor_id, nodes) -> bool:
    seen, current = set(), node_id
    while current is not None and current not in seen:
        if current == ancestor_id or len(seen) >= MAX_MOVE_CHECK_DEPTH:
            return True
        seen.add(current)
        row = nodes.get(current)
        current = row[1] if row else None
    return False


def _unvouched(user_id, old_signing_pk, vouched, objects) -> list[dict]:
    from sezam import key_vouchers

    pk, vouched_set = bytes.fromhex(old_signing_pk), {tuple(e) for e in vouched}
    out = []
    for index, obj in enumerate(objects):
        fields = {k: v for k, v in obj.items() if k != "signed"}
        if not obj["signed"] or key_vouchers.object_entry(fields, user_id, pk) in vouched_set:
            continue
        try:
            message = key_vouchers.signed_message(**fields)
        except ValueError:
            continue  # _verify_sync_signature: verifies nothing
        out.append({"index": index, "message": message.hex()})
    return out


def _below_cases() -> list[dict]:
    cases = []

    def add(name, node_id, ancestor_id, nodes):
        # The input is what the server reads (sync.py _is_below): every
        # folder on the way up until it meets the ancestor, a loop, the top
        # or MAX_MOVE_CHECK_DEPTH folders; one it found nothing for is null.
        nodes, read, current = dict(nodes), {}, node_id
        while (current is not None and current != ancestor_id and current not in read
               and len(read) < MAX_MOVE_CHECK_DEPTH):
            read[current] = nodes.setdefault(current, None)
            current = read[current][1] if read[current] else None
        case = {"name": name, "node_id": node_id, "ancestor_id": ancestor_id, "nodes": read}
        case["expect"] = _is_below(node_id, ancestor_id, read)
        cases.append(case)

    for length in (1, 2, 5, 1024, 1025):
        nodes = _chain(length, "o", "f")
        add(f"chain_{length}__to_the_top", "f000", "zz", nodes)
        add(f"chain_{length}__the_top_is_the_folder", "f000", f"f{length - 1:03d}", nodes)
        if length < 10:
            add(f"chain_{length}__the_start_is_the_folder", "f000", "f000", nodes)
        if 2 < length < 10:
            add(f"chain_{length}__the_folder_is_in_the_middle", "f000", f"f{length // 2:03d}", nodes)
            add(f"chain_{length}__the_folder_is_below", f"f{length // 2:03d}", "f000", nodes)
    add("missing_folder", "f000", "f002", {"f000": [M, "f001"], "f001": None})
    add("unknown_start", "zz", "f000", {})
    add("cycle_of_two", "f000", "f009", {"f000": [M, "f001"], "f001": [M, "f000"]})
    add("self_parent", "f000", "f009", {"f000": [M, "f000"]})
    add("cycle_above", "f000", "f009", {"f000": [M, "f001"], "f001": [M, "f002"], "f002": [M, "f001"]})
    add("cycle_through_it", "f000", "f002", {"f000": [M, "f001"], "f001": [M, "f002"], "f002": [M, "f001"]})
    add("other_owners", "f000", "f002", {"f000": [X, "f001"], "f001": [B, "f002"], "f002": [M, None]})
    assert {c["expect"] for c in cases} == {True, False}
    return cases


def _oid(n: int) -> str:
    return f"01JF0000000000000000000{n:03d}"


def _unvouched_cases() -> list[dict]:
    from sezam import key_vouchers

    rnd = random.Random(1206)
    cases = []
    while len(cases) < 200:
        pk = _pk(rnd.randint(1, 3))
        objects, vouched = [], []
        for n in range(rnd.randint(0, 6)):
            obj = {
                "id": _oid(n), "object_type": rnd.choice(["entry", "node", "folder_key"]),
                "parent_ref": rnd.choice([None, _oid(900)]), "target_user_id": rnd.choice([None, X]),
                "is_deleted": rnd.randint(0, 1), "version": rnd.randint(1, 9),
                "payload_hash": f"{rnd.getrandbits(256):064x}", "signed": rnd.random() < 0.85,
            }
            roll = rnd.random()
            if roll < 0.05:
                obj["id"] = "01JF00000000000000000:0" + f"{n:03d}"
            elif roll < 0.1:
                obj["version"] = 1 << 33
            fields = {k: v for k, v in obj.items() if k != "signed"}
            entry = key_vouchers.object_entry(fields, M, bytes.fromhex(pk))
            vouch = rnd.random()
            if entry is not None and vouch < 0.45:
                vouched.append(list(entry))
            elif entry is not None and vouch < 0.6:  # the version again, under another parent
                other = key_vouchers.object_entry({**fields, "parent_ref": _oid(901)}, M, bytes.fromhex(pk))
                vouched.append(list(other))
            elif entry is not None and vouch < 0.7:  # vouched under another key
                other = key_vouchers.object_entry(fields, M, bytes.fromhex(_pk(9)))
                vouched.append(list(other))
            objects.append(obj)
        case = {"user_id": M, "old_signing_pk": pk, "vouched": vouched, "objects": objects}
        case["expect"] = _unvouched(**case)
        case["name"] = f"unvouched_{len(cases):03d}"
        cases.append(case)
    assert any(c["expect"] for c in cases) and any(not c["expect"] for c in cases)
    return cases


def build_vectors() -> dict:
    teams = _teams()
    return {
        "_comment": (
            "R11-P2-1c (review 11 of de4a8891, core/src/server.rs): the server's restored-keys refusal, "
            "the restore uploader's team admin and the personal tree's owner. Built by "
            "tests/server_rule_vectors.py from the server's rule on 7db7425. Never regenerate it to make "
            "the server pass."
        ),
        "teams": teams,
        "restored_keys": _restored_cases(),
        "uploader_admin": _uploader_cases(teams),
        "revoked_author": _revoked_author_cases(teams),
        "tree_owner": _tree_cases(),
        "is_below": _below_cases(),
        "unvouched": _unvouched_cases(),
    }


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    v = build_vectors()
    VECTORS_PATH.write_text(dump(v), encoding="utf-8", newline="\n")
    print(VECTORS_PATH, {k: len(v[k]) for k in ("restored_keys", "uploader_admin", "revoked_author", "tree_owner",
                                                 "is_below", "unvouched")})
