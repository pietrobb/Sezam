"""Ratchet on the code metrics of review 10 section 8.4 (c02cc47).

CI counts what made findings grow back: broad exception handlers, catches that
swallow the error, personal-tree functions, references to the no-log and
pre-log modes, and team log replays outside the Rust core. The simplification
(2026-12) adds what the desktop stores beside its rows: side notes, operations
and waiting states, each counted once however often it is named. A count may fall;
it may rise only with an entry in the exception register, which names where
and why. When it falls, the baseline is lowered with it (``--update``), so the
gain is kept.

    python scripts/metrics_ratchet.py            # check (tests/test_metrics_ratchet.py runs it)
    python scripts/metrics_ratchet.py --update   # lower the baselines that fell
    python scripts/metrics_ratchet.py --show METRIC   # where a metric counts
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_calls  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "docs" / "METRICS_RATCHET.json"

PY = ("src/*.py", "server/*.py")
JS = ("web/*.js",)
DART = ("mobile/lib/*.dart",)
VAULT = ("src/sezam/*.py",)
_COMMENTS = r"(?:\s|//[^\n]*\n|/\*.*?\*/)*"
# A catch whose body is empty, a comment, or only gives up with a constant.
_SWALLOW = (r"\{" + _COMMENTS + r"(?:(?:return(?:\s+(?:null|false|true|undefined|\[\]|\{\}|new Set\(\)"
            r"|''|\"\"|0|const \[\]|<[^>]*>\[\]))?|continue|break);" + _COMMENTS + r")?\}")


@dataclass(frozen=True)
class Metric:
    name: str
    files: tuple[str, ...]
    pattern: str
    what: str
    distinct: bool = False  # counts the names the pattern's groups find, not the places


METRICS = (
    Metric("except_exception", PY, r"except\s+(?:\(\s*)?(?:Base)?Exception\b",
           "Python handlers for every exception (except Exception / BaseException)"),
    Metric("swallowing_catch_js", JS,
           r"catch\s*(?:\([^)]*\))?\s*" + _SWALLOW
           + r"|\.catch\(\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*(?:\{\s*\}|null|undefined|\[\]|false)\s*\)",
           "JS catches that swallow the error (empty, comment only, or return a constant)"),
    Metric("swallowing_catch_dart", DART,
           r"catch\s*\([^)]*\)\s*" + _SWALLOW + r"|catchError\(\s*\([^)]*\)\s*(?:\{\s*\}|=>\s*null)\s*\)",
           "Dart catches that swallow the error"),
    Metric("personal_tree_functions", PY + JS + DART,
           r"(?:def|function|bool|void|Future<\w+>)\s+\w*[Pp]ersonal_?[Tt]ree\w*\s*\(",
           "functions deciding the personal tree (one rule, review 9 W2)"),
    Metric("no_log_and_pre_log", PY + JS + DART, r"\b_?NO_LOG\w*|\bnoLog\b|pre[-_ ]?log|preLog",
           "references to the no-log mode and pre-log grants (S6 narrows them)"),
    Metric("team_log_replays_outside_core", PY + JS + DART,
           r"(?:def|function|\w[\w<>?, ]*)\s+_?(?:replay\w*|apply_record\w*|applyRecord\w*|_?check_rules\w*)\s*\(",
           "team log replay functions outside core/ (INV-9: one implementation)"),
    # A state that lives across a request is what every failure combination
    # was made of (docs/ROOT_CAUSE_PLAN.md): these three only fall.
    Metric("stored_side_notes", VAULT,
           r"(?m)^([A-Z][A-Z0-9_]*_META)\b[^=\n]*=\s|set_meta(?:_json)?\(\s*(?:f?\"([^\"]+)\"|(?:\w+\.)?([A-Z][A-Z0-9_]+)\b)",
           "names the desktop keeps notes under in vault_meta (*_META constants and every other key it writes)",
           distinct=True),
    Metric("stored_operations", VAULT,
           r"(?m)^(?!(?:QUEUED|REFUSED|HELD|ONE|REVIVED_BODY)\b)([A-Z][A-Z_]*) = \"[a-z_]+\"(?=[^\0]*\ndef put\()"
           r"|CREATE TABLE(?: IF NOT EXISTS)? (\w+)",
           "operations the desktop stores: the outbox kinds (journals, batches, queues) and the tables",
           distinct=True),
    Metric("waiting_states", VAULT, r"PendingState\(\s*(?:\"(\w+)\"|([A-Z]\w*))",
           "states of the desktop that wait for a later step ('sezam status')", distinct=True),
)


def _files(patterns: tuple[str, ...]) -> list[str]:
    listed = subprocess.run(["git", "ls-files", *patterns], cwd=ROOT, check=True,
                            capture_output=True, text=True).stdout.split()
    return [f for f in listed if "/vendor/" not in f]


def named(metric: Metric, text: str) -> set[str]:
    """The names a ``distinct`` metric finds in ``text``."""
    return {next(filter(None, m.groups())) for m in re.finditer(metric.pattern, text)}


def where(metric: Metric) -> dict[str, int]:
    pattern = re.compile(metric.pattern)
    found, seen = {}, set()
    for name in _files(metric.files):
        text = (ROOT / name).read_text(encoding="utf-8", errors="replace")
        if metric.distinct:
            new = named(metric, text) - seen
            seen |= new
            hits = len(new)
        else:
            hits = len(pattern.findall(text))
        if hits:
            found[name] = hits
    return found


def counts() -> dict[str, int]:
    return {m.name: sum(where(m).values()) for m in METRICS}


def load() -> dict:
    return json.loads(REGISTER.read_text(encoding="utf-8"))


def problems(register: dict, now: dict[str, int]) -> list[str]:
    out = []
    for name, count in now.items():
        entry = register.get(name)
        if entry is None:
            out.append(f"{name}: no baseline in {REGISTER.name}")
            continue
        exceptions = entry.get("exceptions", [])
        for item in exceptions:
            if not (str(item.get("where", "")).strip() and str(item.get("reason", "")).strip()):
                out.append(f"{name}: an exception without 'where' and 'reason': {item}")
        allowed = entry["baseline"] + len(exceptions)
        if count > allowed:
            out.append(f"{name} rose to {count} (allowed {allowed}): remove it, or add an entry to "
                       f"{REGISTER.name} under '{name}' with 'where' and 'reason'")
        elif count < allowed:
            # R11-P2-3: a registered exception is counted too; once it or
            # another hit goes, the room it left goes with it.
            out.append(f"{name} fell to {count} (allowed {allowed}): lower the baseline to keep the gain "
                       f"(python scripts/metrics_ratchet.py --update)")
    out += [f"{name}: in {REGISTER.name} but not measured" for name in register if name not in now]
    return out


def update(register: dict, now: dict[str, int]) -> dict:
    for name, count in now.items():
        if name not in register:
            continue
        registered = len(register[name].get("exceptions", []))
        if count < register[name]["baseline"] + registered:
            register[name]["baseline"] = count - registered
    return register


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--show")
    args = parser.parse_args(argv)
    if args.show:
        metric = next(m for m in METRICS if m.name == args.show)
        for name, hits in sorted(where(metric).items(), key=lambda kv: -kv[1]):
            print(f"{hits:4} {name}")
        return 0
    register, now = load(), counts()
    # Review 12 of d70aba5 (process): the clients keep asking the core.
    texts = {name: (ROOT / name).read_text(encoding="utf-8", errors="replace")
             for name in _files(core_calls.FILES)}
    called = core_calls.calls(texts)
    if args.update:
        REGISTER.write_text(json.dumps(update(register, now), indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8", newline="\n")
        register = load()
        core_calls.REGISTER.write_text(
            json.dumps(core_calls.update(core_calls.load(), called), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8", newline="\n")
    found = problems(register, now) + core_calls.problems(core_calls.load(), called, texts)
    for problem in found:
        print(f"metrics ratchet: {problem}", file=sys.stderr)
    for metric in METRICS:
        print(f"{metric.name}: {now[metric.name]}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
