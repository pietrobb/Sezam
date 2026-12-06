"""Review 12 of d70aba5 (process, recommendation 5): of 10 copies of the
core's rules planted in the clients, the ratchet caught 6 and not 4 (gate,
lost_by_server on the desktop, next_cursor).

Each copy here is planted in a copy of the tree and scripts/metrics_ratchet.py
runs there as CI runs it: every one adds a problem. A copy takes a core call's
place (under another name, or in the body of the wrapper that made the call)
or comes under the rule's own name.

A copy that keeps the call and overrides its answer leaves the text alone:
the ratchet cannot see it. The differential rows of gate and next_cursor do
(tests/test_core_differential.py, test_a_*_that_asks_the_core_and_overrides_it_fails).
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TREE = ("src", "server", "web", "mobile/lib", "core/src", "scripts", "docs")

GATE_PY = "\n\ndef _gate_here(**kw):\n    return {'gate': 'pull' if kw.get('recheck') else 'apply'}\n"
CURSOR_PY = "\n\ndef _cursor_here(**kw):\n    return max(kw['last_seq'], kw['max_commit_seq'])\n"


def _sub(pattern: str, repl: str, append: str = ""):
    def plant(text: str) -> str:
        changed, n = re.subn(pattern, repl, text, count=1)
        assert n == 1, pattern
        return changed + append
    return plant


PLANTS = {
    "desktop gate": ("src/sezam/vault/sync_pull.py",
                     _sub(r'sync_core\.call\(\s*"gate",', "_gate_here(", GATE_PY)),
    "desktop next_cursor (pull)": ("src/sezam/vault/sync_pull.py",
                                   _sub(r'sync_core\.call\(\s*"next_cursor",', "_cursor_here(", CURSOR_PY)),

    "desktop lost_by_server": ("src/sezam/vault/sync_common.py", _sub(
        r'return sync_core\.call\("lost_by_server", held=held, served=served\)',
        "seen = {s['id']: s for s in served}\n    return [h for h in held if h['id'] not in seen "
        "or seen[h['id']]['version'] < h['version']]")),
    "web gate": ("web/static/js/app.js", _sub(r"SezamSyncCore\.call\('gate'", "webGateHere('gate'",
                                               "\nfunction webGateHere(_, i) { return { gate: 'apply' }; }\n")),
    "web next_cursor": ("web/static/js/app.js", _sub(
        r"SezamSyncCore\.call\('next_cursor'", "webCursorHere('next_cursor'",
        "\nfunction webCursorHere(_, i) { return Math.max(i.last_seq, i.max_commit_seq); }\n")),
    "web lost_by_server": ("web/static/js/app.js", _sub(
        r"return globalThis\.SezamSyncCore\.call\('lost_by_server', \{",
        "return held.filter(h => !servedObjects.some(s => s.id === h.id)) && ({")),
    "phone gate": ("mobile/lib/services/sync_service.dart", _sub(r"syncCore\('gate'", "_gateHere('gate'")),
    "phone next_cursor": ("mobile/lib/services/sync_service.dart",
                          _sub(r"syncCore\('next_cursor'", "_cursorHere('next_cursor'")),
    "desktop next_cursor under its own name": ("src/sezam/vault/sync_common.py", lambda text: text + (
        "\n\ndef next_cursor(last_seq: int, max_commit_seq: int) -> int:\n"
        "    return max(last_seq, max_commit_seq)\n")),
    "phone check_state under its own name": ("mobile/lib/services/sync_service.dart", lambda text: text + (
        "\nbool checkState(int seq, int head) {\n  return seq <= head;\n}\n")),
}


def _problems(tree: Path) -> set[str]:
    done = subprocess.run([sys.executable, "scripts/metrics_ratchet.py"], cwd=tree,
                          capture_output=True, text=True, timeout=300)
    return {line for line in done.stderr.splitlines() if line.startswith("metrics ratchet:")}


@pytest.fixture(scope="module")
def tree(tmp_path_factory):
    if shutil.which("git") is None:
        pytest.skip("git")
    here = tmp_path_factory.mktemp("tree")
    listed = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", *TREE], cwd=ROOT,
                            check=True,
                            capture_output=True, text=True).stdout.splitlines()
    for name in listed:
        source = ROOT / name
        if source.is_file():
            (here / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, here / name)
    subprocess.run(["git", "init", "-q"], cwd=here, check=True)
    subprocess.run(["git", "add", "."], cwd=here, check=True)
    return here, _problems(here)


@pytest.mark.parametrize("name", sorted(PLANTS))
def test_a_planted_copy_of_a_core_rule_is_caught(tree, name):
    here, before = tree
    path, plant = PLANTS[name]
    target = here / path
    original = target.read_text(encoding="utf-8")
    target.write_text(plant(original), encoding="utf-8", newline="\n")
    try:
        added = _problems(here) - before
    finally:
        target.write_text(original, encoding="utf-8", newline="\n")
    assert added, f"{name}: the ratchet did not see the copy"
