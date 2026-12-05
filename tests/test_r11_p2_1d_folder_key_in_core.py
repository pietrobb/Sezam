"""Review 11 (de4a8891) part 5, S3, R11-P2-1d: which accounts' keys count
for a folder and which key a new item in it is sealed under are the core's.

The page walked the folder tree (app.js folderTreeOwner, keyAuthors) and
ranked a folder's keys itself (nearestFolderDekId), and among keys of equal
standing it put the ones whose unsigned ``scope`` label the server served as
'tier2', 'root', 'personal', 'share' or 'audit' first, so a server picked
which of a folder's keys sealed the next item. One copy now:
core/src/folder_key.rs (folder_key_authors, folder_key), on the shared
vectors tests/vectors/folder_key.json (tests/folder_key_vectors.py, the
page's rule on 90d97c7 without the label). The page is run on every vector,
with each case's labels on its keys, and must answer as the core does,
through the core.
"""

from __future__ import annotations

import base64
import json

from sezam.vault import sync_core
from tests.folder_key_vectors import VECTORS_PATH, build_vectors, dump
from tests.test_review_web import APP, _function, _run_source, pytestmark  # noqa: F401

VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

# The page's functions on either side of the change (its parent had the walk
# in folderTreeOwner/keyAuthors/ulidTimeMs).
PAGE = [name for name in ("nearestFolderDekId", "webFolderTree", "webKeyAuthors", "keyAuthors",
                          "folderTreeOwner", "ulidTimeMs") if f"function {name}(" in APP]

# Facts the page proves elsewhere (signatures, archives, the log), given here.
STUBS = """
function provenDekSuccessors() { return { ...state.successorMap }; }
function webLogAdmins() { return new Set(state.logAdmins); }
function webTeamFolderAbove() { return null; }
"""


def test_the_vectors_are_the_ones_the_generator_writes():
    assert VECTORS_PATH.read_text(encoding="utf-8") == dump(build_vectors())


def _input(case: dict) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "expect", "labels")}


def test_the_core_answers_every_vector():
    for case in VECTORS["folder_key"]:
        assert sync_core.call("folder_key", **_input(case)) == case["expect"], case["name"]
    for case in VECTORS["key_authors"]:
        assert sync_core.call("folder_key_authors", **_input(case)) == case["expect"], case["name"]


def _payload(dek_id: str | None) -> dict:
    if not dek_id:
        return {}
    head = bytes([1, 1, 0]) + dek_id.encode() + bytes(47)
    return {"payload": base64.b64encode(head).decode()}


def _sync_object(obj: dict, labels: dict) -> dict:
    out = {k: obj[k] for k in ("id", "object_type", "parent_ref", "is_deleted", "signer")}
    out.update(_payload(obj["dek_id"]))
    if obj["object_type"] == "dek" and labels.get(obj["id"]):
        out["scope"] = labels[obj["id"]]
    return out


def _page_state(case: dict) -> dict:
    labels = case.get("labels") or {}
    nodes = {nid: {"id": nid, "parent_ref": n["parent_ref"], "dekId": n["dek_id"],
                   **({} if n["opened"] else {"_undecryptable": True})}
             for nid, n in (case.get("nodes") or {}).items()}
    return {
        "userId": case["own_user_id"],
        "kekDekIds": case["own_kek_deks"],
        "teamLog": {"team": {}, "records": []} if case["log_admins"] is not None else None,
        "logAdmins": case["log_admins"] or [],
        "syncObjects": {o["id"]: _sync_object(o, labels) for o in case["objects"]},
        "nodes": nodes,
        "entries": {e["id"]: {"id": e["id"], "parent_ref": e["parent_ref"], "dekId": e["dek_id"],
                              **({"tier": e["tier"]} if e["tier"] is not None else {})}
                    for e in case.get("entries", [])},
        "outbox": {o["id"]: _sync_object(o, labels) for o in case.get("queued", [])},
        "deks": {k: "held" for k in case.get("held", [])},
        "successorMap": case.get("successors", {}),
    }


def _page(cases: list[dict], call: str) -> list[dict]:
    script = """(() => {
  const asked = [];
  const real = globalThis.SezamSyncCore.call;
  globalThis.SezamSyncCore.call = (op, args) => { asked.push(op); return real(op, args); };
  const out = [];
  for (const c of state.cases) {
    for (const key of Object.keys(state)) if (key !== 'cases') delete state[key];
    Object.assign(state, c.state);
    Date.now = () => c.now;
    asked.length = 0;
    let answer;
    try { answer = %s; } catch (e) {
      answer = e.folderKeyFromFuture ? { key: null, from_future: true } : { error: String(e) };
    }
    out.push({ answer, asked: [...new Set(asked)] });
  }
  return out;
})()""" % call
    cases = [{"state": _page_state(c), "now": c.get("now_ms", 0), "folder": c.get("folder"),
              "folders": c.get("folders"), "opened": "nodes" in c} for c in cases]
    helpers = STUBS + "\n".join(_function(name) for name in PAGE)
    return _run_source(helpers, script, {"cases": cases})


def test_the_page_seals_under_the_key_the_core_names():
    cases = VECTORS["folder_key"]
    out = _page(cases, "{ key: nearestFolderDekId(c.folder), from_future: false }")
    for case, got in zip(cases, out):
        assert got["answer"] == case["expect"], case["name"]
        assert "folder_key" in got["asked"], case["name"]


def test_a_label_the_server_serves_does_not_pick_the_folder_s_key():
    """A folder with two keys of equal standing: the later one is its key,
    whatever label the server serves on either (90d97c7: the earlier)."""
    cases = [c for c in VECTORS["folder_key"] if c["name"].startswith(("later_key_", "earlier_key_"))]
    assert len(cases) == 10
    out = _page(cases, "{ key: nearestFolderDekId(c.folder), from_future: false }")
    later = cases[0]["held"][1]
    assert [got["answer"]["key"] for got in out] == [later] * 10


def test_the_page_takes_keys_from_the_authors_the_core_names():
    cases = VECTORS["key_authors"]
    out = _page(cases, "webKeyAuthors(state.syncObjects, state.userId, c.folders,"
                       " c.opened ? state.nodes : null).map(s => [...s].sort())")
    for case, got in zip(cases, out):
        assert got["answer"] == case["expect"], case["name"]
        assert "folder_key_authors" in got["asked"], case["name"]
