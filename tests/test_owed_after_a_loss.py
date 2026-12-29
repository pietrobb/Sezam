"""What the new start after a loss of the server's data still owes.

The old recovery goes before the new start is there. ``tests/model/owed.json``
keeps what its tests promised, a line for each promise:

- ``tests``: the packages of the simplification that owe a part of it, each with
  the new tests that hold that part, "test_file::test_name" (of the phone:
  "mobile/test/file.dart::name"). An empty list is an empty place.
- ``was``: the old tests that held it. They are deleted; they can be read at the
  git tag before-old-recovery-goes. Nothing here asks for them.

Whoever fills a place lowers OPEN. The last commit of a package adds its name to
DONE. Before the new start is given to anybody, OPEN is 0.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWED = json.loads((ROOT / "tests/model/owed.json").read_text(encoding="utf-8"))
PACKAGES = {"4.3", "4.4", "4.5", "4.5b", "4.6a", "4.6b"}

PROMISES = 36  # may only grow
OPEN = 56  # empty places; may only fall
DONE: list[str] = []  # packages that are finished


def test_no_promise_is_dropped_and_each_has_a_package():
    assert [line["id"] for line in OWED] == list(range(1, PROMISES + 1))
    for line in OWED:
        assert line["promise"] and line["tests"] and set(line["tests"]) <= PACKAGES, line["id"]


def test_each_test_that_is_named_exists():
    for name in {name for line in OWED for names in line["tests"].values() for name in names}:
        file, _, test = name.partition("::")
        dart = file.endswith(".dart")
        text = (ROOT / (file if dart else f"tests/{file}.py")).read_text(encoding="utf-8")
        assert test and (test in text if dart else re.search(rf"def {re.escape(test)}\(", text)), name


def test_the_empty_places_are_counted_and_a_finished_package_has_none():
    empty = [(package, line["id"]) for line in OWED for package, names in line["tests"].items() if not names]
    assert len(empty) == OPEN, "a place was filled: lower OPEN" if len(empty) < OPEN else "OPEN may only fall"
    assert set(DONE) <= PACKAGES and not [place for place in empty if place[0] in DONE]
