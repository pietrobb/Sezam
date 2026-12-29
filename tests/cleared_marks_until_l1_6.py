"""A server without its delete marks, made by hand. Commit L1-6 deletes this file.

The server has cleared no mark since 50f5213. The programs still read what such
a server said (``gc_floor_seq``, the answer 410, ``collected_object``) until
L1-6, and the tests that hold how they read it need one. The list of these
tests is in tests/test_the_old_recovery_is_gone.py; no other test may use this.
"""

from __future__ import annotations


def clear_marks(db, remembered: bool = False) -> None:
    """``remembered``: the server kept the number and hash of each item, as the
    last servers that cleared marks did."""
    rows = db._storage["vault_objects"]
    marks = [o for o in rows if o.get("is_deleted")]
    assert marks, "nothing is deleted on this server"
    db._storage["vault_objects"] = [o for o in rows if not o.get("is_deleted")]
    if remembered:
        db._storage["collected_objects"] += [
            {key: o[key] for key in ("id", "version", "payload_hash", "commit_seq")}
            for o in marks if o["object_type"] in ("node", "entry")]
    counter = db._storage["commit_counter"][0]
    counter["gc_floor_seq"] = max(counter.get("gc_floor_seq") or 0, *(o["commit_seq"] for o in marks))
