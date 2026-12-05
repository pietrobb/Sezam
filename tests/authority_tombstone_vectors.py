"""tests/vectors/authority_tombstone.json: authority_unauthorized_writes on
tombstones (U9/SM18, #518, TL7), the cases core/tests/authority_tombstone.rs
asked the core alone (review 11 R11-P2-4: mutants T1 and P2 survived on the
Python binding and the web module, which no vector of these reached).

Each case: the core's input, the answer field and what it must hold. The
team is teams[0] of tests/vectors/authority.json: F1 sealed with D1, OWN
writes in it, READER reads.

    python -m tests.authority_tombstone_vectors   # rewrite the file
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = ROOT / "tests" / "vectors" / "authority_tombstone.json"

OWN = "01JM0000000000000000000002"  # write access in F1
READER = "01JM0000000000000000000003"  # read access in F1
FORMER_ADMIN = "01JM0000000000000000000001"
OWNER = "01JM0000000000000000000004"
F1 = "01JF0000000000000000000001"
D1 = "01JD0000000000000000000001"  # F1's key in the log
D2 = "01JD0000000000000000000002"  # F1's key READER made while admin
D4 = "01JD0000000000000000000004"  # F1's next key, by OWN
ITEM = "01JENTRY000000000000000001"
TOP = "01JNODE0000000000000000001"
PERSONAL = "01JNODE0000000000000000002"


def _team() -> dict:
    return json.loads((ROOT / "tests" / "vectors" / "authority.json").read_text(encoding="utf-8"))["teams"][0]


def _entry(signer: str, dek_id: str | None, deleted: bool) -> dict:
    return {"id": ITEM, "object_type": "entry", "parent_ref": F1, "signer": signer,
            "is_deleted": int(deleted), "dek_id": dek_id}


def _over(name: str, tombstone: dict, team: dict, previous: dict, expect: list) -> dict:
    return {
        "name": name,
        "input": {"objects": [tombstone], "own_user_id": OWN, "team": team, "team_admins": None,
                  "previous": [previous]},
        "field": "by_team_log",
        "expect": expect,
    }


def _removal(name: str, signer: str, with_log: bool, expect: list) -> dict:
    return {
        "name": name,
        "input": {
            "objects": [{"id": ITEM, "object_type": "entry", "parent_ref": PERSONAL, "signer": signer,
                         "is_deleted": 1, "dek_id": None}],
            "own_user_id": OWN,
            "team": _team() if with_log else None,
            "team_admins": None,
            "context": {
                "known_nodes": [
                    {"id": TOP, "object_type": "node", "parent_ref": None},
                    {"id": PERSONAL, "object_type": "node", "parent_ref": TOP},
                ],
                "personal_trees": {PERSONAL: OWNER},
            },
        },
        "field": "blocked",
        "expect": expect,
    }


def build_vectors() -> dict:
    former = _team()
    former["former_admins"] = {F1: [READER]}
    own_key = _team()
    own_key["folders"][F1] = [
        {"author": FORMER_ADMIN, "dek_id": D1},
        {"author": READER, "dek_id": D2},
        {"author": OWN, "dek_id": D4},
    ]
    own_key["dek_index"][D2] = [F1, 1]
    own_key["dek_index"][D4] = [F1, 2]
    return {"cases": [
        # U9 (SM18): a tombstone over a copy held deleted is judged by that copy's key (T1).
        _over("a_readers_tombstone_over_a_held_tombstone_is_refused_by_the_log",
              _entry(READER, None, True), _team(), _entry(FORMER_ADMIN, D1, True), [ITEM]),
        _over("a_readers_tombstone_over_a_live_copy_is_refused_by_the_log",
              _entry(READER, None, True), _team(), _entry(FORMER_ADMIN, D1, False), [ITEM]),
        _over("a_writers_tombstone_over_a_held_tombstone_is_applied",
              _entry(OWN, None, True), _team(), _entry(FORMER_ADMIN, D1, True), []),
        # Stateful-deep 46608917972: a former admin's pulled tombstone counts.
        _over("a_former_admins_pulled_tombstone_is_applied",
              _entry(READER, None, True), former, _entry(OWN, D1, False), []),
        # #518: sealed with a key of that folder its author made, for good.
        _over("a_tombstone_sealed_with_its_authors_own_key_stays_applied_after_the_next_key",
              _entry(READER, D2, True), own_key, _entry(OWN, D1, False), []),
        # TL7: with a log only the owner removes from a personal tree (P2).
        _removal("with_a_log_another_member_does_not_remove_from_a_personal_tree", READER, True, [ITEM]),
        _removal("with_a_log_the_owner_removes_from_its_personal_tree", OWNER, True, []),
        _removal("without_a_log_another_account_does_not_remove", READER, False, [ITEM]),
        _removal("without_a_log_this_account_removes", OWN, False, []),
    ]}


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    VECTORS_PATH.write_text(dump(build_vectors()), encoding="utf-8", newline="\n")
    print(VECTORS_PATH, len(build_vectors()["cases"]))
