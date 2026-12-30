"""python stories.py [OUT]: every planted mistake and every other rule (readings_and_mistakes.sh), and of each the shortest
story, as data: stories.json. A step is the label the model gives it, `["push", 1, 0, null]`, so that a program can follow it.
Needs about 30 minutes; run it again when model.py, run.py or worlds.py change."""
import gc
import json
import re
import sys
from pathlib import Path

import run
from worlds import WORLDS

HERE = Path(__file__).resolve().parent


def runs():
    """(world, rules, limit) of readings_and_mistakes.sh: one list for the search and for the stories."""
    for text in re.findall(r'"([^"]*[a-z]=[^"]*)"', (HERE / "readings_and_mistakes.sh").read_text(encoding="utf-8")):
        world, *options = text.split(";")
        options = dict(o.split("=", 1) for o in options)
        yield world, options, int(options.pop("limit", 10 ** 9))


def shortest(world, rules, limit):
    """The shortest story; and, if that one only ends in "no way out", the shortest that loses or gives away a text."""
    found = run.explore(WORLDS[world], rules, limit, quiet=True)["stories"]
    found = sorted((len(path), "minor" in what, what, path) for what, path in found.items() if "counted" not in what)
    harm = [f for f in found if f[2][0] in "12" and found[0][2][0] not in "12"]
    name = f"{world}; {', '.join(f'{k}={v}' for k, v in rules.items())}"
    for more, (_, _, what, path) in zip(("", "; the harm"), found[:1] + harm[:1]):
        yield dict(name=name + more, world=world, rules=rules, finding=what, steps=path)


def main(out):
    gc.disable()
    run.tell = lambda world, path, way=None: path           # the labels, not the sentences
    stories = []
    for number, (world, rules, limit) in enumerate(runs(), 1):
        stories += shortest(world, rules, limit)
        print(number, world, rules, file=sys.stderr, flush=True)
    text = ",\n".join(json.dumps(s) for s in stories)
    Path(out).write_text(f"[\n{text}\n]\n", encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else HERE / "stories.json")
