"""phone-demote review 2 B1: a held copy under an account's own key whose
signer the device keeps no record of is judged as signed by that key's owner.

Revision 1 (6153927) judged a pulled move out of a team folder against the
copy it left (rules::held_there): a copy under a key the log does not know
is no part of the folder when its signer cannot write there. The signer came
from the held copy, and the desktop's held row names none
(sync_writers._authority_previous), so every such copy counted as signed by
nobody, as no part of the folder, and any member's pulled move out of it was
taken. Alice (Fin write) holds p1 in Fin/S2 under her own personal key, a
copy the core and the server take as valid (finding 204); a lying server
serves Carol's (Fin read, Ops write) move of p1 into Ops, and Alice's desktop
took it: p1 left Fin, signed by Carol.

Now a held copy naming no signer is signed by the owner of the account's own
key it is sealed with (the only signer item_refusal takes for it), and one
whose signer is still not known is part of the folder. A former writer's own
copy counts in the window as hers does (wrote_there); her own move out made
while she could write is still followed after the re-key (no x1 back).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from sezam import cli, teamlog
from sezam.vault import sync_core
from sezam.vault.revocation import grant_member, push_with_queued_revocations
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r11_p2_4_core_vectors_on_bindings import _on_the_page
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
TEAM = json.loads((ROOT / "tests" / "vectors" / "authority.json").read_text(encoding="utf-8"))["teams"][1]
ADMIN, W, R = "01JM0000000000000000000001", "01JM0000000000000000000002", "01JM0000000000000000000003"
F1, F2 = "01JF0000000000000000000001", "01JF0000000000000000000002"
D2, D3 = "01JD0000000000000000000002", "01JD0000000000000000000003"
SUB, ITEM = "01JNODE0000000000000000001", "01JENTRY000000000000000001"
OWN_KEY = "01JPDEK0000000000000000001"
NO_WRITE = "team log gives no write access here"
NODES = [{"id": F1, "object_type": "node", "parent_ref": None},
         {"id": SUB, "object_type": "node", "parent_ref": F1},
         {"id": F2, "object_type": "node", "parent_ref": None}]


def _team_state(state: str) -> dict:
    """Team 1 (W writes F1, R reads it) with F2 (both write there); W made a
    reader of F1 in the window before F1's next key, or after it."""
    team = copy.deepcopy(TEAM)
    team["access"][F2] = {W: "write", R: "write"}
    team["folders"][F2] = [{"author": ADMIN, "dek_id": D2}]
    team["dek_index"][D2] = [F2, 0]
    if state != "writer":
        team["access"][F1][W] = "read"
    if state == "window":
        team["former_writers"] = {F1: [W]}
        team["stale"] = {F1: [ADMIN]}
    if state == "rekeyed":
        team["folders"][F1].append({"author": ADMIN, "dek_id": D3})
        team["dek_index"][D3] = [F1, 1]
    return team


def _entry(parent: str, signer: str | None, dek_id: str) -> dict:
    obj = {"id": ITEM, "object_type": "entry", "parent_ref": parent, "dek_id": dek_id, "is_deleted": False}
    if signer is not None:
        obj["signer"] = signer
    return obj


def _input(state: str, mover: str, shape: str, key_signer: str | None = W) -> dict:
    """`mover`'s pulled copy of ITEM in F2; the device (W's) holds ITEM in
    F1/SUB under W's own key OWN_KEY: with its signer (page, phone) or none
    (desktop); `key_signer` the signer this device knows for OWN_KEY."""
    held = _entry(SUB, W if shape == "page" else None, OWN_KEY)
    context = {"known_nodes": NODES, "vouched": []}
    if key_signer is not None:
        context["personal_dek_signers"] = {OWN_KEY: key_signer}
    return {"objects": [_entry(F2, mover, D2)], "own_user_id": W, "previous": NODES + [held],
            "context": context, "team": _team_state(state)}


CASES = (
    # A writer's own-key copy is part of F1: a reader of F1 does not take it out.
    (("writer", R, "desktop"), NO_WRITE),
    (("writer", R, "page"), NO_WRITE),
    # So is a former writer's in the window.
    (("window", R, "desktop"), NO_WRITE),
    (("window", R, "page"), NO_WRITE),
    # Its signer still not known: part of F1.
    (("writer", R, "desktop", None), NO_WRITE),
    # Her own move out made while she could write: followed, also after the re-key.
    (("writer", W, "desktop"), None),
    (("window", W, "desktop"), None),
    (("rekeyed", W, "desktop"), None),
    (("rekeyed", W, "page"), None),
)


def _refusal(out: dict):
    return out["refusals"].get(ITEM), ITEM in out["blocked"]


def test_the_python_binding_judges_a_held_own_key_copy_by_its_keys_signer():
    for args, refusal in CASES:
        got = sync_core.call("authority_unauthorized_writes", **_input(*args))
        assert _refusal(got) == (refusal, refusal is not None), args


def test_the_page_judges_a_held_own_key_copy_by_its_keys_signer():
    got = _on_the_page([("authority_unauthorized_writes", _input(*args)) for args, _ in CASES])
    for (args, refusal), out in zip(CASES, got, strict=True):
        assert _refusal(out) == (refusal, refusal is not None), args


def _write_input(state: str, mover: str, held_signer: str | None,
                 key_signer: str = W, key_parent: str | None = None) -> dict:
    """authority_write_refusal's pulled rule (sealing false), OWN_KEY's record
    among the objects (signed by W, an account's own key: no parent)."""
    objects = NODES + [_entry(SUB, held_signer, OWN_KEY),
                       {"id": OWN_KEY, "object_type": "dek", "parent_ref": key_parent, "signer": key_signer}]
    return {"writes": [_entry(F2, mover, D2)], "objects": objects, "team": _team_state(state), "sealing": False}


WRITE_CASES = (
    (("writer", R, None), NO_WRITE),
    (("window", R, None), NO_WRITE),
    (("rekeyed", W, None), None),
    (("writer", R, W), NO_WRITE),
    # Review 3 N1 (AM2): a key record with a parent is no account's own key
    # and says nothing about who signed the copy: its signer is not known and
    # the copy stays part of F1, for a reader's move and W's after the re-key.
    (("writer", R, None, R, SUB), NO_WRITE),
    (("rekeyed", W, None, W, SUB), NO_WRITE),
)


def test_the_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer():
    for args, refusal in WRITE_CASES:
        assert sync_core.call("authority_write_refusal", **_write_input(*args))[0]["refusal"] == refusal, args


def test_the_pages_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer():
    got = _on_the_page([("authority_write_refusal", _write_input(*args)) for args, _ in WRITE_CASES])
    for (args, refusal), out in zip(WRITE_CASES, got, strict=True):
        assert out[0]["refusal"] == refusal, args


def _asked_without_sealing() -> tuple[dict, list[dict], list]:
    """Review 2 N2: the move_refusal questions of downgrade_write_to_read
    asked without `sealing` (the mirrors always pass it; the op's default
    is the push rule)."""
    vectors = json.loads((ROOT / "tests" / "vectors" / "team_log.json").read_text(encoding="utf-8"))
    scenario = next(s for s in vectors["scenarios"] if s["name"] == "downgrade_write_to_read")
    asked = [q for q in scenario["questions"] if q["fn"] == "move_refusal" and len(q["args"]) in (3, 4)]
    assert len(asked) >= 2
    state = teamlog.replay(scenario["records"]).to_core()
    return state, [{"fn": q["fn"], "args": q["args"]} for q in asked], [q["answer"] for q in asked]


def test_a_move_asked_without_sealing_is_a_push_on_the_python_binding():
    state, questions, answers = _asked_without_sealing()
    assert sync_core.call("team_log_ask", state=state, questions=questions) == answers


def test_a_move_asked_without_sealing_is_a_push_on_the_page():
    state, questions, answers = _asked_without_sealing()
    assert _on_the_page([("team_log_ask", {"state": state, "questions": questions})]) == [answers]


def _team(url, tmp_path, alice_ops: str):
    """Fin (Alice writes, Carol reads) and Ops (Carol writes, Alice
    `alice_ops`); Alice's S2 in Fin and p1 in Fin/S2 under her own personal
    key (her own write; the server takes it: her own key, Fin write)."""
    laptop = _vault(tmp_path / "laptop", "admin")
    fin = laptop.create_node("Fin")
    ops = laptop.create_node("Ops")
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    carol_id, carol = _logged_member(url, tmp_path, laptop, "carol", keep=True)
    _share_with_logged_member(url, laptop, alice_id, fin, "write")
    _share_with_logged_member(url, laptop, carol_id, fin, "read")
    _share_with_logged_member(url, laptop, carol_id, ops, "write")
    _share_with_logged_member(url, laptop, alice_id, ops, alice_ops)
    _client(alice, url).pull()
    s2 = alice.create_node("S2", parent_id=fin)
    assert s2 in {a["id"] for a in _client(alice, url).push()["accepted"]}
    mine = alice.create_personal_folder("Mine")
    p1 = alice.create_entry(mine, "p1", [{"key": "password", "value": "p-a1", "sensitive": True}])
    assert p1 in {a["id"] for a in _client(alice, url).push()["accepted"]}
    return {"laptop": laptop, "alice": alice, "alice_id": alice_id, "carol": carol, "carol_id": carol_id,
            "fin": fin, "ops": ops, "s2": s2, "mine": mine, "p1": p1}


def _into_s2(db, t, url):
    alice, p1 = t["alice"], t["p1"]
    own_dek, own_raw = alice.dek_mgr.get_dek_for_node(t["mine"])
    own_raw = bytes(own_raw)
    _forge(db, alice, t["alice_id"], copy.deepcopy(_server_object(db, p1)), own_raw, own_raw, own_dek, t["s2"])
    _client(alice, url).pull()
    assert _where(alice, p1) == (t["s2"], "p-a1")
    return own_raw


def _where(vault, oid):
    row = vault.db.fetchone("SELECT node_id FROM entries WHERE id = ? AND is_deleted = 0", (oid,))
    try:
        value = vault.get_field_value(oid, "password")
    except Exception as err:  # noqa: BLE001  (no key of this device opens it)
        value = f"<{type(err).__name__}>"
    return (row[0] if row else None), value


def _move_to_ops(db, t, signer, signer_id, own_raw):
    ops_dek = _key_of(t["laptop"], t["ops"])
    ops_raw = bytes(t["laptop"].dek_mgr.unlock_dek(ops_dek))
    _forge(db, signer, signer_id, copy.deepcopy(_server_object(db, t["p1"])), own_raw, ops_raw, ops_dek,
           t["ops"])


def test_a_readers_forged_move_of_her_own_key_copy_is_refused_on_her_desktop(server, tmp_path):  # noqa: F811
    """Red on 6153927: Alice's desktop took Carol's forged move (pulled 1):
    p1 left Fin for Ops, signed by Carol."""
    url, db = server
    t = _team(url, tmp_path, "read")
    own_raw = _into_s2(db, t, url)
    _move_to_ops(db, t, t["carol"], t["carol_id"], own_raw)
    _client(t["alice"], url).pull()
    assert _where(t["alice"], t["p1"]) == (t["s2"], "p-a1")


def test_her_own_move_made_while_she_could_write_is_followed_after_the_rekey(server, tmp_path):  # noqa: F811
    """No x1: Alice moved p1 (her own key) from Fin/S2 into Ops on another of
    her devices while she wrote Fin; her desktop pulls that move only after
    the admin made her a reader of Fin and re-keyed it. It follows the move."""
    url, db = server
    t = _team(url, tmp_path, "write")
    own_raw = _into_s2(db, t, url)
    old = _key_of(t["laptop"], t["fin"])
    grant_member(t["laptop"], _client(t["laptop"], url), t["alice_id"], t["fin"], "read",
                 confirm_fingerprint=lambda fp: True)
    push_with_queued_revocations(t["laptop"], _client(t["laptop"], url))
    assert _key_of(t["laptop"], t["fin"]) != old, "the downgrade's re-key was not made"
    _client(t["alice"], url).pull()
    assert _where(t["alice"], t["p1"]) == (t["s2"], "p-a1")
    _move_to_ops(db, t, t["alice"], t["alice_id"], own_raw)
    _client(t["alice"], url).pull()
    assert _where(t["alice"], t["p1"]) == (t["ops"], "p-a1")
