"""phone-demote review 1 B1: the move rule of a member made a reader, through
the Python binding and the web module as the clients load them (the cases
of core/tests/authority_write.rs, which asks the core itself).

W moved an item from team folder F1 to F2 while W could write F1, then was
made a reader of F1. Pulled in the window (W lowered while F1's key D1 is
current), or after F1's next key D3 by a device still holding the item
under D1, the move is taken; pushed by W now, it is not; out of a copy under
F1's current key, it is not taken either.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from sezam.vault import sync_core
from tests.test_r11_p2_4_core_vectors_on_bindings import _on_the_page
from tests.test_review_web import pytestmark  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
TEAM = json.loads((ROOT / "tests" / "vectors" / "authority.json").read_text(encoding="utf-8"))["teams"][1]
ADMIN, W = "01JM0000000000000000000001", "01JM0000000000000000000002"
F1, F2 = "01JF0000000000000000000001", "01JF0000000000000000000002"
D1, D2, D3 = "01JD0000000000000000000001", "01JD0000000000000000000002", "01JD0000000000000000000003"
SUB, ITEM = "01JNODE0000000000000000001", "01JENTRY000000000000000001"
NO_WRITE = "team log gives no write access here"


def _demoted(rekeyed: bool) -> dict:
    team = copy.deepcopy(TEAM)
    team["access"][F1][W] = "read"
    team["access"][F2] = {W: "write"}
    team["folders"][F2] = [{"author": ADMIN, "dek_id": D2}]
    team["dek_index"][D2] = [F2, 0]
    if rekeyed:
        team["folders"][F1].append({"author": ADMIN, "dek_id": D3})
        team["dek_index"][D3] = [F1, 1]
    else:
        team["former_writers"] = {F1: [W]}
        team["stale"] = {F1: [ADMIN]}
    return team


def _item(parent: str, signer: str, dek_id: str) -> dict:
    return {"id": ITEM, "object_type": "entry", "parent_ref": parent, "signer": signer, "dek_id": dek_id,
            "is_deleted": False}


def _input(rekeyed: bool, held_signer: str, held_dek: str, sealing: bool) -> dict:
    objects = [{"id": F1, "object_type": "node", "parent_ref": None},
               {"id": SUB, "object_type": "node", "parent_ref": F1},
               {"id": F2, "object_type": "node", "parent_ref": None},
               _item(SUB, held_signer, held_dek)]
    return {"writes": [_item(F2, W, D2)], "objects": objects, "team": _demoted(rekeyed), "sealing": sealing}


CASES = (
    ((False, W, D1, False), None),
    ((False, W, D1, True), NO_WRITE),
    ((True, W, D1, False), None),
    ((True, W, D1, True), NO_WRITE),
    ((True, ADMIN, D3, False), NO_WRITE),
)


def test_the_python_binding_follows_a_move_made_while_she_could_write():
    for args, refusal in CASES:
        assert sync_core.call("authority_write_refusal", **_input(*args))[0]["refusal"] == refusal, args


def test_the_page_follows_a_move_made_while_she_could_write():
    got = _on_the_page([("authority_write_refusal", _input(*args)) for args, _ in CASES])
    for (args, refusal), out in zip(CASES, got, strict=True):
        assert out[0]["refusal"] == refusal, args
