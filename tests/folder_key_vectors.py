"""Builds tests/vectors/folder_key.json (review 11 R11-P2-1d,
core/src/folder_key.rs): outside team folders, whose keys count for a folder
and which key a new item in it is sealed under.

* key_authors: this account and the owner of the folder's tree (app.js
  folderTreeOwner/keyAuthors);
* folder_key: the nearest folder's key (app.js nearestFolderDekId below its
  team-log branch), or ``from_future`` when that folder's only keys are dated
  in the future.

The expected answers are the page's rule on 90d97c7, copied below, with the
unsigned ``scope`` label taken out of the ranking (FIX_PLAN_R11 part 5: the
page read it). What the label stood for comes from a signed fact instead: a
re-key's successor is the folder's key unless the keys it retired are named
only by tier-2 items (test_review8_web_replayed_key_choice). ``labels`` gives each case's keys the label a lying server
serves; only the page's test uses it, and nothing may depend on it. Run
``python -m tests.folder_key_vectors`` to write the file; never regenerate it
to make a client pass.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Optional

VECTORS_PATH = Path(__file__).parent / "vectors" / "folder_key.json"

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ME = "01JF0000000000000000000ME0"
ADMIN = "01JF0000000000000000000AD0"
EVE = "01JF0000000000000000000EV0"
USERS = (ME, ADMIN, EVE)
NOW_MS = 1_790_000_000_000
SLACK_MS = 10 * 60 * 1000
LABELS = ("folder", "tier2", "root", "personal", "share", "audit", None)


def ulid(ms: int, tag: int) -> str:
    head = ""
    for _ in range(10):
        head = CROCKFORD[ms % 32] + head
        ms //= 32
    tail = ""
    for _ in range(16):
        tail = CROCKFORD[tag % 32] + tail
        tag //= 32
    return head + tail


# -- the page's rule on 90d97c7, without the scope label -----------------------

def ulid_time_ms(key_id: str) -> Optional[int]:
    if len(key_id) < 10:
        return None
    time = 0
    for ch in key_id[:10].upper():
        if ch not in CROCKFORD:
            return None
        time = time * 32 + CROCKFORD.index(ch)
    return time


def tree_owner(case: dict, node_id: Optional[str], opened: Optional[dict]) -> Optional[str]:
    objects = {o["id"]: o for o in case["objects"]}
    seen = set()
    rec = objects.get(node_id) if node_id else None
    while rec and rec["object_type"] == "node" and rec["id"] not in seen:
        if not rec.get("parent_ref"):
            node = opened.get(rec["id"]) if opened is not None else None
            if opened is not None and not (node and node["opened"]):
                return None
            signer = rec.get("signer")
            dek_id = (node or {}).get("dek_id") or rec.get("dek_id")
            own = case.get("own_user_id")
            if own and dek_id and dek_id in case.get("own_kek_deks", []):
                return own
            admins = case.get("log_admins")
            if admins is not None and signer and signer not in admins:
                dek = objects.get(dek_id) if dek_id else None
                personal = bool(dek and dek["object_type"] == "dek" and not dek.get("parent_ref")
                                and dek.get("signer") == signer)
                if not personal:
                    return None
            return signer
        seen.add(rec["id"])
        rec = objects.get(rec["parent_ref"])
    return None


def key_authors(case: dict, folder: Optional[str], opened: Optional[dict]) -> list[str]:
    authors = {case["own_user_id"]} if case.get("own_user_id") else set()
    owner = tree_owner(case, folder, opened)
    if owner:
        authors.add(owner)
    return sorted(authors)


def folder_key(case: dict) -> dict:
    objects = {o["id"]: o for o in case["objects"]}
    nodes = case["nodes"]
    authors = set(key_authors(case, case["folder"], nodes))
    retired = case["successors"]
    successors = set(retired.values())
    latest = case["now_ms"] + SLACK_MS
    held_ids = set(case["held"])
    entries = case["entries"]

    def author(entry_id):
        rec = objects.get(entry_id)
        return rec.get("signer") if rec else None

    def seals_folder(dek_id, node_id):
        return (any(n.get("parent_ref") == node_id and n.get("dek_id") == dek_id for n in nodes.values())
                or any(e.get("parent_ref") == node_id and e["dek_id"] == dek_id and e.get("tier") != 2
                       for e in entries))

    def seals_tier2(dek_id):
        return any(e["dek_id"] == dek_id and e.get("tier") == 2 and author(e["id"]) in authors
                   for e in entries)

    def successor_role(dek_id, node_id):
        tier2, seen, todo = False, set(), [dek_id]
        while todo:
            at = todo.pop()
            for old in sorted(k for k, new in retired.items() if new == at):
                if old in seen:
                    continue
                seen.add(old)
                if seals_folder(old, node_id):
                    return 2
                if seals_tier2(old):
                    tier2 = True
                else:
                    todo.append(old)
        return 0 if tier2 else 2

    def role(dek_id, node_id):
        if seals_folder(dek_id, node_id):
            return 2
        if dek_id in successors:
            return successor_role(dek_id, node_id)
        return 0 if seals_tier2(dek_id) else 1

    keys = list(case["objects"]) + [
        {**o, "signer": case.get("own_user_id")} for o in case["queued"]
        if o["object_type"] == "dek" and o["id"] not in objects
    ]
    visited = set()
    node_id = case["folder"]
    while node_id and node_id not in visited:
        visited.add(node_id)
        folder_keys = [o for o in keys
                       if o["object_type"] == "dek" and not o.get("is_deleted")
                       and o.get("parent_ref") == node_id and o["id"] in held_ids and o["id"] not in retired
                       and o.get("signer") in authors]
        held = [o for o in folder_keys if (t := ulid_time_ms(o["id"])) is not None and t <= latest]
        if not held and folder_keys:
            return {"key": None, "from_future": True}
        if held:
            several = len(held) > 1
            held.sort(key=lambda o: (role(o["id"], node_id) if several else 2, o["id"]))
            return {"key": held[-1]["id"], "from_future": False}
        node_id = (nodes.get(node_id) or {}).get("parent_ref")
    return {"key": None, "from_future": False}


# -- cases -------------------------------------------------------------------------

class _Ids:
    def __init__(self):
        self.tag = 0

    def __call__(self, ms: int = NOW_MS - 86_400_000) -> str:
        self.tag += 1
        return ulid(ms, self.tag)


def _scenario(rng: random.Random, ids: _Ids) -> dict:
    objects, nodes, entries, queued, labels = [], {}, [], [], {}
    folders = []
    tops = []
    for _ in range(rng.randint(1, 3)):
        top = ids()
        tops.append(top)
        folders.append((top, None))
        for depth in range(rng.randint(0, 3)):
            sub = ids()
            folders.append((sub, folders[-1][0] if depth else top))
    keys_of, signer_of = {}, {}
    personal = []
    for fid, parent in folders:
        signer = rng.choice(USERS)
        keys = []
        for _ in range(rng.choice((0, 1, 2, 2, 3))):
            when = rng.choice((NOW_MS - 86_400_000, NOW_MS - 1000, NOW_MS + SLACK_MS - 1,
                               NOW_MS + SLACK_MS + 5000, NOW_MS + 86_400_000))
            if rng.random() < 0.6:
                when = NOW_MS - rng.randint(1, 10**9)
            kid = ids(when)
            keys.append(kid)
            objects.append({"id": kid, "object_type": "dek", "parent_ref": fid,
                            "is_deleted": rng.random() < 0.08,
                            "signer": rng.choice((ME, ME, ME, signer, signer, ADMIN, EVE, None)),
                            "dek_id": None})
            labels[kid] = rng.choice(LABELS)
        keys_of[fid] = keys
        signer_of[fid] = signer
        if parent is None and rng.random() < 0.4:
            pk = ids()
            personal.append(pk)
            objects.append({"id": pk, "object_type": "dek", "parent_ref": None, "is_deleted": False,
                            "signer": signer if rng.random() < 0.8 else rng.choice(USERS), "dek_id": None})
            labels[pk] = rng.choice(LABELS)
    every_key = [k for ks in keys_of.values() for k in ks] + personal
    for fid, parent in folders:
        own_keys = keys_of[fid] + (personal if parent is None else [])
        sealed = rng.choice(own_keys) if own_keys and rng.random() < 0.8 else (
            rng.choice(every_key) if every_key and rng.random() < 0.5 else None)
        if rng.random() < 0.05:
            parent = ids()  # a folder this browser does not know
        objects.append({"id": fid, "object_type": "node", "parent_ref": parent, "is_deleted": False,
                        "signer": signer_of[fid] if rng.random() < 0.8 else rng.choice(USERS + (None,)),
                        "dek_id": sealed})
        if rng.random() < 0.9:
            nodes[fid] = {"parent_ref": parent, "dek_id": sealed if rng.random() < 0.9 else None,
                          "opened": rng.random() < 0.9}
    if len(folders) > 1 and rng.random() < 0.05:
        a, b = rng.sample([f for f, _ in folders], 2)
        for o in objects:
            if o["id"] == a:
                o["parent_ref"] = b
        for o in objects:
            if o["id"] == b:
                o["parent_ref"] = a
        nodes[a] = {**nodes.get(a, {"dek_id": None, "opened": True}), "parent_ref": b}
        nodes[b] = {**nodes.get(b, {"dek_id": None, "opened": True}), "parent_ref": a}
    for _ in range(rng.randint(0, 6)):
        if not every_key:
            break
        eid = ids()
        fid = rng.choice(folders)[0]
        kid = rng.choice(keys_of[fid] or every_key) if rng.random() < 0.8 else rng.choice(every_key)
        tier = rng.choice((0, 1, 2, 2, None))
        entries.append({"id": eid, "parent_ref": fid, "dek_id": kid, "tier": tier})
        objects.append({"id": eid, "object_type": "entry", "parent_ref": fid, "is_deleted": False,
                        "signer": rng.choice(USERS + (None,)), "dek_id": kid})
    if rng.random() < 0.3:
        fid = rng.choice(folders)[0]
        qid = rng.choice(every_key) if every_key and rng.random() < 0.3 else ids()
        queued.append({"id": qid, "object_type": "dek", "parent_ref": fid, "is_deleted": False,
                       "signer": None, "dek_id": None})
        labels.setdefault(qid, rng.choice(LABELS))
    successors = {}
    for fid, ks in keys_of.items():
        if len(ks) > 1 and rng.random() < 0.5:
            chain = rng.sample(ks, rng.randint(2, len(ks)))
            for old, new in zip(chain, chain[1:]):
                successors[old] = new
    held = sorted(k for k in every_key + [q["id"] for q in queued] if rng.random() < 0.93)
    tops_keys = [k for t in tops for k in keys_of[t]] + personal
    own_kek = sorted(k for k in tops_keys if rng.random() < 0.3)
    log_admins = rng.choice((None, None, [ADMIN], [ADMIN, ME], []))
    folder = rng.choice([f for f, _ in folders] * 3 + [None, ids()])
    rng.shuffle(objects)
    return {
        "objects": objects, "own_user_id": rng.choice((ME, ME, ME, None)), "own_kek_deks": own_kek,
        "log_admins": log_admins, "nodes": nodes, "folder": folder, "entries": entries, "queued": queued,
        "held": held, "successors": successors, "now_ms": NOW_MS, "labels": labels,
    }


def _named() -> list[dict]:
    """The cases the label decided on 90d97c7 (the page took the later key
    only when neither was labelled other than 'folder')."""
    cases = []
    top, early, late = "01JF0000000000000000000TOP", ulid(NOW_MS - 9000, 1), ulid(NOW_MS - 5000, 2)
    base = {
        "objects": [
            {"id": top, "object_type": "node", "parent_ref": None, "is_deleted": False, "signer": ME,
             "dek_id": early},
            {"id": early, "object_type": "dek", "parent_ref": top, "is_deleted": False, "signer": ME,
             "dek_id": None},
            {"id": late, "object_type": "dek", "parent_ref": top, "is_deleted": False, "signer": ME,
             "dek_id": None},
        ],
        "own_user_id": ME, "own_kek_deks": [], "log_admins": None,
        "nodes": {top: {"parent_ref": None, "dek_id": early, "opened": True}},
        "folder": top, "entries": [], "queued": [], "held": [early, late], "successors": {},
        "now_ms": NOW_MS,
    }
    for label in ("tier2", "root", "personal", "share", "audit"):
        cases.append({"name": f"later_key_labelled_{label}_is_still_the_later_key", **base,
                      "labels": {early: "folder", late: label}})
        cases.append({"name": f"earlier_key_unlabelled_later_labelled_{label}", **base,
                      "labels": {early: None, late: label}})
    sub = "01JF0000000000000000000SUB"
    child = {**base, "objects": base["objects"] + [
        {"id": sub, "object_type": "node", "parent_ref": top, "is_deleted": False, "signer": ME,
         "dek_id": early}],
        "nodes": {**base["nodes"], sub: {"parent_ref": top, "dek_id": early, "opened": True}}}
    cases.append({"name": "a_key_sealing_a_subfolder_outranks_a_later_key_labelled_folder", **child,
                  "labels": {early: "tier2", late: "folder"}})
    # A tier-2 key re-keyed: its successor is a tier-2 key too, not the
    # folder's (the label said so on 90d97c7; the tier-2 item says so now).
    old_tier2, new_tier2, item = ulid(NOW_MS - 7000, 3), ulid(NOW_MS - 3000, 4), ulid(NOW_MS - 6000, 5)
    rekeyed = {**child, "objects": child["objects"] + [
        {"id": old_tier2, "object_type": "dek", "parent_ref": top, "is_deleted": False, "signer": ME,
         "dek_id": None},
        {"id": new_tier2, "object_type": "dek", "parent_ref": top, "is_deleted": False, "signer": ME,
         "dek_id": None},
        {"id": item, "object_type": "entry", "parent_ref": top, "is_deleted": False, "signer": ME,
         "dek_id": old_tier2}],
        "entries": [{"id": item, "parent_ref": top, "dek_id": old_tier2, "tier": 2}],
        "held": [early, old_tier2, new_tier2], "successors": {old_tier2: new_tier2}}
    cases.append({"name": "a_tier2_key_s_successor_is_not_the_folder_s_key", **rekeyed,
                  "labels": {early: "folder", old_tier2: "tier2", new_tier2: "tier2"}})
    cases.append({"name": "a_tier2_key_s_successor_is_not_the_folder_s_key_unlabelled", **rekeyed,
                  "labels": {}})
    mid = ulid(NOW_MS - 5000, 6)
    twice = {**rekeyed, "objects": rekeyed["objects"] + [
        {"id": mid, "object_type": "dek", "parent_ref": top, "is_deleted": False, "signer": ME,
         "dek_id": None}],
        "held": [early, old_tier2, mid, new_tier2], "successors": {old_tier2: mid, mid: new_tier2}}
    cases.append({"name": "a_tier2_key_re_keyed_twice_stays_tier2", **twice, "labels": {}})
    strangers = {**rekeyed, "objects": [{**o, "signer": EVE} if o["id"] == item else o
                                        for o in rekeyed["objects"]]}
    cases.append({"name": "a_tier2_item_another_account_signed_proves_no_tier2_key", **strangers,
                  "labels": {new_tier2: "tier2"}})
    folder_rekeyed = {**rekeyed, "entries": [{"id": item, "parent_ref": top, "dek_id": old_tier2, "tier": 1}]}
    cases.append({"name": "a_folder_key_s_successor_is_the_folder_s_key", **folder_rekeyed,
                  "labels": {early: "folder", old_tier2: "folder", new_tier2: "tier2"}})
    return cases


def build_vectors() -> dict:
    rng = random.Random(1121)
    ids = _Ids()
    key_cases, author_cases = [], []
    for name, case in [(c.pop("name"), c) for c in _named()]:
        key_cases.append({"name": name, **case, "expect": folder_key(case)})
    for n in range(260):
        case = _scenario(rng, ids)
        key_cases.append({"name": f"random_{n:03d}", **case, "expect": folder_key(case)})
        folders = [o["id"] for o in case["objects"] if o["object_type"] == "node"] + [None, ids()]
        rng.shuffle(folders)
        tree = {k: case[k] for k in ("objects", "own_user_id", "own_kek_deks", "log_admins")}
        for opened_name, opened in [(("all", None), ("opened", case["nodes"]))[n % 2]]:
            author_case = {"name": f"random_{n:03d}__{opened_name}", **tree, "folders": folders}
            if opened is not None:
                author_case["nodes"] = opened
            author_case["expect"] = [key_authors(case, f, opened) for f in folders]
            author_cases.append(author_case)
    kinds = [("future" if c["expect"]["from_future"] else "key" if c["expect"]["key"] else "none")
             for c in key_cases]
    assert kinds.count("key") >= 100 and kinds.count("future") >= 10 and kinds.count("none") >= 50, kinds
    return {
        "_comment": (
            "R11-P2-1d (review 11 of de4a8891, core/src/folder_key.rs): a folder's key authors and the key a "
            "new item in it is sealed under, outside team folders. Built by tests/folder_key_vectors.py from "
            "the page's rule on 90d97c7 without the unsigned scope label. 'labels' are what a server serves "
            "and must not change any answer. Never regenerate it to make a client pass."
        ),
        "folder_key": key_cases,
        "key_authors": author_cases,
    }


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    v = build_vectors()
    VECTORS_PATH.write_text(dump(v), encoding="utf-8", newline="\n")
    print(VECTORS_PATH, {k: len(v[k]) for k in ("folder_key", "key_authors")})
