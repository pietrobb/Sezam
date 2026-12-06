"""Builds tests/vectors/server_rules.json (review 11 R11-P2-1c,
core/src/server.rs): the server's decisions the core now makes.

* restored_keys: INV-2 for one member a restored team log names
  (server/app/team_log.py _refuse_restored_keys with _own_rotations and
  _after): None, "keys" or "admin_only";
* uploader_admin: the uploader of a restore is the team admin here
  (_uploader_team_admin), on real signed logs of tests/team_log_trust_vectors;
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
        "tree_owner": _tree_cases(),
    }


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    v = build_vectors()
    VECTORS_PATH.write_text(dump(v), encoding="utf-8", newline="\n")
    print(VECTORS_PATH, {k: len(v[k]) for k in ("restored_keys", "uploader_admin", "tree_owner")})
