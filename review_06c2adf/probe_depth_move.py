"""Depth limit: a move of a subtree is judged only at the moved folder on pull.
Devices that held the subtree keep it; a device pulling from 0 refuses its deep part."""
import json, sezam_sync_core

ME = "U" * 26
def node(i, parent):
    return {"id": i, "object_type": "node", "parent_ref": parent, "is_deleted": False, "signer": ME}
def call(objs, known=()):
    out = json.loads(sezam_sync_core.call("authority_unauthorized_writes", json.dumps({
        "objects": objs, "own_user_id": ME, "context": {"known_nodes": list(known)}})))
    if "error" in out: raise SystemExit(out)
    return out["ok"]

chain = [node("A%02d" % k, None if k == 0 else "A%02d" % (k - 1)) for k in range(60)]
sub = [node("F%d" % k, "R" if k == 0 else "F%d" % (k - 1)) for k in range(10)]
root = node("R", None)
# 1) laptop held chain + R + subtree (all shallow, accepted)
print("initial batch blocked:", call(chain + [root] + sub)["blocked"])
# 2) another member/client moves F0 under A59 (signed move); laptop's delta batch = [F0']
moved = node("F0", "A59")
v = call([moved], known=chain)
print("delta with the move, blocked:", v["blocked"], v["refusals"])
# 3) new device (or full resync) pulls everything from 0
v = call(chain + [root, moved] + sub[1:])
print("from-zero batch blocked:", sorted(v["blocked"]))
