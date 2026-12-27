"""Builds tests/vectors/team_log_passed_rotations.json: what each client asks
the core about a fork whose two sides took different identity rotations
(I20; the desktop's team_log_fork.passed_rotations, the page's
TL.passedRotations, the phone's teamLogPassedRotations).

Each case is a device's copy (``local``), the server's records (``served``)
and what the device knows. The admin's account starts on K1; ``expect`` says
by hand, as hashes, which lost rotations nobody makes again (``moot``), which
records the core's split is asked about (``served``), the keys its last
rotation must name (``held_keys``) and what stays withdrawn; ``then`` is the
split's answer to it: ``{fork, missing}`` (followed; ``missing`` without the
moot ones) or a refusal.

Run ``python -m tests.team_log_passed_rotation_vectors`` to write the file;
never regenerate it to make a client pass.
"""

from __future__ import annotations

import json
from pathlib import Path

from sezam import teamlog as tl
from tests.team_log_fork_vectors import _base, _rotate_again
from tests.team_log_vectors import A, Actor, B, D, E, F1, F2, K, Log

VECTORS_PATH = Path(__file__).parent / "vectors" / "team_log_passed_rotations.json"
K1, K2, K3, K4, K5 = A, D, E, Actor("K4", 60), Actor("K5", 80)  # the keys of the admin's account, one after the other


def _on(log: Log, *steps, then=()) -> Log:
    """``log`` with the admin's rotations ``steps``, then the records of ``then``."""
    current = K1
    for new in steps:
        _rotate_again(log, current, new)
        current = new
    for step in then:
        step(log, current)
    return log


def _key(log: Log, signer: Actor) -> None:
    log.add("folder.key", A, {"folder": F2, "gen": 0, "dek_id": K[2], "prev_dek_id": None}, signer=signer)


def _role_to_bob(log: Log, signer: Actor) -> None:
    log.add("member.role", A, {"user_id": B.uid, "role": "admin"}, signer=signer)


def _bob_rotates(log: Log, _signer: Actor) -> None:
    proof = E.sk.sign(tl.new_key_message(log.state.head_hash, B.uid, E.spk, E.epk)).signature.hex()
    log.add("member.keys", B, {"user_id": B.uid, "signing_pk": E.spk, "encryption_pk": E.epk, "new_key_sig": proof})


def _case(name: str, local: Log, served: Log, held: Actor | None, then: dict | str, *, moot=(), without=(),
          names: Actor | None = None, user: Actor = A, withdrawn=(), released=()) -> dict:
    """``moot``: seqs of ``local``; ``without``, ``withdrawn``, ``released``: of ``served``."""
    def hashes(log: Log, seqs) -> list[str]:
        return [tl.record_hash(log.records[seq]) for seq in seqs]

    def keys(actor: Actor | None) -> list[str] | None:
        return None if actor is None else [actor.spk, actor.epk]

    return {
        "name": name, "local": local.records, "served": served.records, "user_id": user.uid,
        "held_keys": keys(held), "withdrawn": sorted(hashes(served, withdrawn)),
        "expect": {
            "moot": sorted(hashes(local, moot)),
            "served": hashes(served, [seq for seq in range(len(served.records)) if seq not in without]),
            "held_keys": keys(names or held),
            "withdrawn": sorted(hashes(served, [seq for seq in withdrawn if seq not in released])),
        },
        "then": then if isinstance(then, dict) else {"refusal": then},
    }


def build_cases() -> list[dict]:
    link, both = _on(_base(), K3), _on(_base(), K2, K3)  # records 3 and 3, 4
    on = _on(_base(), K3, K4)  # K3 by the one link, then K4
    followed = {"fork": 3, "missing": []}
    return [
        _case("the_way_the_other_desktop_took", link, both, K3, followed, moot=[3], without=[3]),
        _case("the_way_this_one_did_not_take", both, link, K3, followed, moot=[3, 4]),
        _case("what_was_made_on_the_way_stays", link, _rotate_again(_on(_base(), K2, then=[_key]), K2, K3), K3,
              followed, moot=[3], without=[3]),
        _case("lost_changes_are_made_again", _on(_base(), then=[_key]), both, K3,
              {"fork": 3, "missing": [3]}, without=[3]),
        _case("withdrawn_when_it_followed_the_link", link, both, K3, followed, moot=[3], without=[3],
              withdrawn=[3, 4], released=[3, 4]),
        _case("withdrawn_and_more_made_there_since", link, _on(_base(), K2, K3, then=[_key]), K3, followed, moot=[3],
              without=[3], withdrawn=[3, 4], released=[3, 4]),
        _case("withdrawn_and_bob_rotated_there_since", link, _on(_base(), K2, then=[_bob_rotates]), K2, followed,
              withdrawn=[3], released=[3]),
        _case("a_rotation_still_to_be_sent", link, both, K4, followed, moot=[3], without=[3], names=K3),
        _case("a_rotation_still_to_be_sent_after_the_other_way", both, link, K4, followed, moot=[3, 4], names=K3),
        _case("the_keys_of_the_backup_taken_over", link, _on(_base(), K2), K2, followed,
              withdrawn=[3], released=[3]),
        # One rotation later: the server is back on keys this account left since. The last lost
        # rotation is made again, by a desktop that holds the keys it is from.
        _case("back_on_the_keys_before_this_ones", on, both, K4, {"fork": 3, "missing": [4]}, moot=[3], without=[3]),
        _case("back_on_them_by_the_one_link", _on(_base(), K2, K3, K4), link, K4, {"fork": 3, "missing": [5]},
              moot=[3, 4]),
        _case("two_rotations_later", _on(_base(), K3, K4, K5), both, K5, {"fork": 3, "missing": [5]}, moot=[3, 4],
              without=[3]),
        _case("two_rotations_the_backup_has_none_of", both, _on(_base(), then=[_key]), K3,
              {"fork": 3, "missing": [4]}, moot=[3]),
        _case("back_on_them_and_withdrawn", on, both, K4, {"fork": 3, "missing": [4]}, moot=[3], without=[3],
              withdrawn=[3, 4], released=[3, 4]),
        _case("back_on_them_and_the_backups_keys_taken_over", on, both, K3, followed, moot=[3], without=[3]),
        # Refused as before.
        _case("only_the_step_in_between", link, _on(_base(), K2), K3,
              "its record 3 names keys this device does not hold"),
        _case("past_the_keys_held", link, _on(_base(), K2, K3, K4), K3,
              "its record 3 names keys this device does not hold", moot=[3]),
        _case("back_on_the_step_in_between", on, _on(_base(), K2), K4,
              "its record 3 names keys this device does not hold", moot=[3]),
        _case("back_on_them_and_more_made_there", on, _on(_base(), K2, K3, then=[_role_to_bob]), K4,
              "its record 4 is one this device withdrew", moot=[3], without=[3], withdrawn=[3, 4]),
        _case("the_role_withdrawn_stays_withdrawn", link, _on(_base(), K2, K3, then=[_role_to_bob]), K3,
              "its record 5 is one this device withdrew", moot=[3], without=[3], withdrawn=[3, 4, 5], released=[3, 4]),
        # K2 may be stolen: only what this device made itself is followed under it.
        _case("a_key_left_behind_signs_the_role", link, _on(_base(), K2, then=[_role_to_bob]), K2,
              "its record 3 is one this device withdrew", withdrawn=[3]),
        # A member's device.
        _case("a_member_saw_the_step_in_between", both, link, B, followed, user=B, moot=[3, 4]),
        _case("a_member_never_saw_the_step", link, both, B, followed, user=B, moot=[3]),
        _case("a_member_waits_for_the_rest", _on(_base(), K2, K3, then=[_key]), link, B,
              "record 5 this device saw is not on the server's side (it follows once its author makes that "
              "change again)", user=B, moot=[3, 4]),
        _case("a_member_waits_for_the_keys_it_saw", both, _on(_base(), K2, then=[_key]), B,
              "record 4 this device saw is not on the server's side (it follows once its author makes that "
              "change again)", user=B),
        _case("a_member_meets_the_way_on_from_the_keys_it_saw", both, on, B, followed, user=B, moot=[3, 4]),
        _case("a_member_waits_for_the_rotation_made_since", on, both, B,
              "record 4 this device saw is not on the server's side (it follows once its author makes that "
              "change again)", user=B),
        # No rotation at all, and a device that is locked.
        _case("no_rotation", _base().key(F1, 0, K[1], None), _on(_base(), then=[_key]), K1,
              {"fork": 3, "missing": [3]}),
        _case("a_device_that_holds_no_keys", link, both, None, followed, moot=[3], without=[3], names=K3),
    ]


def build_vectors() -> dict:
    return {
        "_comment": (
            "I20: what each client asks the core about a fork whose two sides took different identity "
            "rotations. Built by tests/team_log_passed_rotation_vectors.py, the answers by "
            "hand. Never regenerate it to make a client pass."
        ),
        "cases": build_cases(),
    }


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    VECTORS_PATH.write_text(dump(build_vectors()), encoding="utf-8", newline="\n")
    print(VECTORS_PATH)
