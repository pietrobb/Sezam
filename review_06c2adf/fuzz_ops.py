import json, sezam_sync_core, itertools
B = [-(2**63), -1, 0, 1, 2**63-1]
def c(op, a):
    out = json.loads(sezam_sync_core.call(op, json.dumps(a)))
    if out.get("error") == "internal": print("PANIC", op, a)
    return out
for l, m, g in itertools.product(B, B, B):
    for h in B + [None]:
        c("next_cursor", {"last_seq": l, "max_commit_seq": m, "gc_floor_seq": g, "head_commit_seq": h})
for s, h in itertools.product(B, B + [None]):
    for gone in (True, False):
        for rp, rc in itertools.product((True, False), repeat=2):
            c("gate", {"checkpoint": {"seq": s, "anchor_token": ""}, "reply": {"gone": gone, "head_commit_seq": h, "check_token": None}, "rollback_pending": rp, "recheck": rc})
print("cursor/gate done")
import re, pathlib
ops = set(re.findall(r'"((?:server|folder_key|trust|signers|team_log)_[a-z_]+)" =>', "".join(p.read_text() for p in pathlib.Path("core/src").rglob("*.rs"))))
print(len(ops), "ops")
junk = [{}, {"x": 1}, [], "a", 0, None, {"held": [], "served": []}]
for op in sorted(ops):
    for j in junk:
        c(op, j)
print("junk done")
