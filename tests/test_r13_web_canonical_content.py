"""int8-fix: the page compares two copies of an item by webCanonicalContent.

Two comparisons rest on it: the rebase's webCopiesHoldTheSameContent (N4)
and, since int8-fix, handleModalSave's check after its pull (deep d15-tl),
which wrote its own canonical JSON before (tests/test_core_ratchet.py took it
for a copy of the core's team_log_canonical). A copy another client sealed
again holds the same keys in the order its writer gave them (the desktop's
model, the phone's map, the page's object), so the text must not depend on
that order, and must still tell another value, another nesting or another
array order apart.
"""

from __future__ import annotations

import json
import subprocess

from tests.node_support import node_cmd
from tests.test_review_web import _function, pytestmark  # noqa: F401


def _texts(values: list) -> list[str]:
    script = _function("webCanonicalContent") + (
        "\nconst values = JSON.parse(process.argv[1]);"
        "\nprocess.stdout.write(JSON.stringify(values.map(webCanonicalContent)));\n"
    )
    out = subprocess.run(
        [node_cmd(), "-e", script, json.dumps(values)],
        capture_output=True, text=True, timeout=60, check=True,
    )
    return json.loads(out.stdout)


def test_the_same_content_in_another_key_order_is_the_same_text():
    web = {"name": "E5", "tags": ["a"], "fields": [{"label": "u", "value": "x", "sort_order": 0}],
           "meta": {"b": 1, "a": None}}
    desktop = {"meta": {"a": None, "b": 1}, "fields": [{"sort_order": 0, "value": "x", "label": "u"}],
               "tags": ["a"], "name": "E5"}
    a, b = _texts([[None, web], [None, desktop]])
    assert a == b
    assert a == '[null,{"fields":[{"label":"u","sort_order":0,"value":"x"}],"meta":{"a":null,"b":1},' \
                '"name":"E5","tags":["a"]}]'


def test_another_value_nesting_or_order_of_a_list_is_another_text():
    base = {"name": "E5", "fields": [{"label": "u", "value": "x"}, {"label": "p", "value": "y"}]}
    others = [
        {"name": "E5", "fields": [{"label": "u", "value": "x2"}, {"label": "p", "value": "y"}]},
        {"name": "E5", "fields": [{"label": "p", "value": "y"}, {"label": "u", "value": "x"}]},
        {"name": "E5", "fields": {"label": "u", "value": "x"}},
        {"name": "E5", "fields": [{"label": "u", "value": "x"}, {"label": "p", "value": "y"}], "extra": None},
        {"name": "E5", "fields": [{"label": "u", "value": "x"}, {"label": "p", "value": "1"}][:1]},
    ]
    texts = _texts([base, *others, ["F1", base], ["F2", base]])
    assert len(set(texts)) == len(texts), texts
