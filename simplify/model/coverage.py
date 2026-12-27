"""python coverage.py DIR...: which pairs and serious triples of failures are in a world that was searched to the end."""
import glob
import json
import sys
from itertools import combinations_with_replacement

from worlds import WORLDS

LOSSES = ("restore", "put back", "put back all", "wipe")
OTHERS = {"information file lost": "file", "device lost": "lost", "damaged row": "spoil", "start without need": "command",
          "former admin starts": "stale"}
SERIOUS = LOSSES + ("information file lost", "device lost", "damaged row", "former admin starts")


def holds(world, wanted):
    """Can all the wanted failures happen in one story of this world?"""
    losses = [f for f in wanted if f in LOSSES]
    if len(losses) > world.budget.get("loss", 0) or not set(losses) <= world.losses:
        return False
    if "wrong tick" in wanted and world.ticks != "any":
        return False
    return all(world.budget.get(OTHERS[f], 0) >= wanted.count(f) for f in wanted if f in OTHERS)


done = [json.loads(line) for d in sys.argv[1:] for f in glob.glob(d + "/*.json") for line in open(f)]
worlds = [WORLDS[r["world"]] for r in done if r["complete"] and not r["rules"] and not WORLDS[r["world"]].lying]
for size, kinds in ((2, LOSSES + tuple(OTHERS) + ("wrong tick",)), (3, SERIOUS)):
    sets = [c for c in combinations_with_replacement(kinds, size) if all(c.count(f) == 1 for f in c if f not in LOSSES)]
    missing = [c for c in sets if not any(holds(w, c) for w in worlds)]
    print(f"{'pairs' if size == 2 else 'serious triples'}: {len(sets)}, covered {len(sets) - len(missing)}")
    for c in missing:
        print("   missing:", " + ".join(c))
