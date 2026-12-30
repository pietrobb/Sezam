"""Do the rules fit together? The worlds of the model, each searched in every order of events.

    python tests/model/search.py small      # the worlds that end in seconds: the CI job `rules`
    python tests/model/search.py all        # every world and every mistake, about three hours of computing: every night

Red: a world where something breaks that MODEL.md does not name, or a mistake or other rule the model no longer notices.
"""
from __future__ import annotations

import gc
import os
import re
import sys
from multiprocessing import Pool
from pathlib import Path

import run
import stories
from worlds import WORLDS

SMALL = """handover, private folder; two losses, two starts; handover; needless starts; removal of a member with a device, no edits;
    lost device, handover; a member seizes the role; removal, no edits; joining, two admin devices; tiny; private folder shared;
    handover and removal; items with a creator; liar, one edit; former admin forges a right; clock, two starts; two losses, handover;
    any ticks, lost device; admin's keys and password, alone; former admin starts; two losses, removal; admin's keys, no password;
    former admin, damaged row, lost device; former admin, damaged row, file lost; two losses, former admin;
    removal of a member with a device, two devices; liar, one device; taken out, then shared; handover, edit; two folders;
    lost device, removal; new folder, one device; two losses, password; joining; download again from Settings;
    two backups, handover; removal, one device each; forgotten password"""
KNOWN = {"liar, claims a loss", "liar, edits", "liar, forged row"}      # one trick of a lying server is accepted: RULES.md [Q16]


def names(text: str) -> list[str]:
    return [" ".join(name.split()) for name in text.split(";")]


def every_world() -> list[tuple]:
    """The worlds of all.sh with its limits, then every mistake and other rule."""
    text = (Path(__file__).parent / "all.sh").read_text(encoding="utf-8")
    limit = int(re.search(r"limit=(\d+)", text)[1])
    worlds = [(name.removesuffix("$L"), {}, limit if name.endswith("$L") else 10 ** 9)
              for name in re.findall(r'"([^"]+)"', text.split("./batch.sh", 1)[1]) if not name.startswith("$1")]
    return worlds + list(stories.runs())


def search(job: tuple) -> tuple[str, list[str]]:
    world, rules, limit = job
    gc.disable()
    found = run.explore(WORLDS[world], rules, limit, quiet=True)
    broken = [what for what in found["counts"] if "counted" not in what]
    if rules:
        wrong = [] if broken else ["the model does not notice it any more"]
    else:
        wrong = [line for what in broken if world not in KNOWN or "LOST TEXT" not in what for line in [what, *found["stories"][what]]]
        wrong += ["not searched to the end"] if limit == 10 ** 9 and not found["complete"] else []
    return f"{world} {rules or ''}: {found['states']} states, {found['seconds']} s", wrong


def main(which: str) -> int:
    jobs = [(name, {}, 10 ** 9) for name in names(SMALL)] if which == "small" else every_world()
    red = 0
    with Pool(int(os.environ.get("PROCESSES", os.cpu_count())), maxtasksperchild=1) as pool:
        for line, wrong in pool.imap(search, jobs, chunksize=1):
            print("RED" if wrong else "ok ", line, *wrong, sep="\n    " if wrong else " ", flush=True)
            red += bool(wrong)
    return bool(red)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
