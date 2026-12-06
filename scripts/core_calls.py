"""The clients ask the core; a rule of the core is not copied into a client.

Review 12 of d70aba5 (process): of 10 copies of the core's rules planted in
the clients, the metrics ratchet caught 6 (team log replays by their names)
and not 4 (gate, lost_by_server on the desktop, next_cursor): a copy that
takes a core call's place under another name, or in the body of the wrapper
that made the call, changes no count it kept.

Two checks, run by scripts/metrics_ratchet.py:

* every client (desktop src/, server/, web/, phone mobile/lib/) keeps its
  calls to the core, per rule, as docs/CORE_CALLS.json counts them: a call
  that goes is a rule the client now decides itself, unless an entry under
  "removed" names where and why. A new call raises the count (``--update``).
* a client function named after a rule of the core (gate, next_cursor,
  _lostByServer, ...) calls the core for it (or a function of the rule's name
  that does): a copy under the rule's own name.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "docs" / "CORE_CALLS.json"
CLIENTS = (("src/", "desktop"), ("server/", "server"), ("web/", "web"), ("mobile/lib/", "phone"))
FILES = ("src/*.py", "server/*.py", "web/*.js", "mobile/lib/*.dart")
CALL = re.compile(r"(?:sync_core\.call|SezamSyncCore\.call|syncCore)\(\s*['\"](\w+)['\"]")
DEFINITION = (r"^([ \t]*)(?:(?:async\s+)?def|(?:async\s+)?function|(?:static\s+)?(?:Future<[^\n(]*?>|[A-Z]\w*"
              r"(?:<[^\n(]*?>)?\??|bool|int|void|String|double|dynamic))\s+_?({names})\s*\(")


def client(path: str) -> str:
    return next((name for prefix, name in CLIENTS if path.startswith(prefix)), "")


def calls(texts: dict[str, str]) -> dict[str, int]:
    """'<client> <rule>' -> how many calls to the core ask for it."""
    found = Counter()
    for path, text in texts.items():
        if who := client(path):
            found.update(f"{who} {rule}" for rule in CALL.findall(text))
    return dict(sorted(found.items()))


def _camel(rule: str) -> str:
    first, *rest = rule.split("_")
    return first + "".join(part.title() for part in rest)


def _body(lines: list[str], start: int, indent: str) -> str:
    """The lines after a definition until one at its indentation or less
    (a closing brace there is the body's end)."""
    out = []
    for line in lines[start + 1:]:
        stripped = line.strip()
        if stripped and len(line) - len(line.lstrip()) <= len(indent) and not stripped.startswith((")", "]")):
            if stripped.startswith("}"):
                out.append(line)
            break
        out.append(line)
    return "\n".join(out)


def copies(texts: dict[str, str], rules: set[str]) -> list[str]:
    """Client functions named after a rule of the core that do not ask it."""
    if not rules:
        return []
    by_name = {}
    for rule in rules:
        by_name[rule] = by_name[_camel(rule)] = rule
    pattern = re.compile(DEFINITION.format(names="|".join(sorted(by_name, key=len, reverse=True))), re.M)
    out = []
    for path, text in texts.items():
        if not client(path):
            continue
        lines = text.split("\n")
        for found in pattern.finditer(text):
            rule = by_name[found.group(2)]
            line = text.count("\n", 0, found.start())
            body = text[found.end():text.find("\n", found.end())] + "\n" + _body(lines, line, found.group(1))
            asks = rule in CALL.findall(body) or re.search(
                rf"\b_?(?:{rule}|{_camel(rule)})\w*\s*\(", body)
            if not asks:
                out.append(f"{path}:{line + 1} {found.group(2)} decides the core's rule '{rule}' itself "
                           f"(call the core: sync_core.call / SezamSyncCore.call / syncCore('{rule}', ...))")
    return out


def load() -> dict:
    return json.loads(REGISTER.read_text(encoding="utf-8"))


def problems(register: dict, now: dict[str, int], texts: dict[str, str]) -> list[str]:
    out = []
    removed = Counter()
    for item in register.get("removed", []):
        if not (str(item.get("where", "")).strip() and str(item.get("reason", "")).strip()):
            out.append(f"core calls: a removal without 'where' and 'reason': {item}")
        removed[str(item.get("where", "")).strip()] += 1
    kept = register.get("calls", {})
    for key in sorted(set(kept) | set(now)):
        have, allowed = now.get(key, 0), kept.get(key, 0) - removed[key]
        if have < allowed:
            out.append(f"core calls: {key} fell to {have} (kept {allowed}): the client decides that rule itself; "
                       f"call the core, or add an entry to {REGISTER.name} 'removed' with 'where': '{key}' "
                       f"and 'reason'")
        elif have > allowed:
            out.append(f"core calls: {key} rose to {have} (kept {allowed}): keep it "
                       f"(python scripts/metrics_ratchet.py --update)")
    out += [f"core calls: {why}" for why in copies(texts, sync_rules())]
    return out


def sync_rules() -> set[str]:
    """The sync rules core/src/json.rs answers (gate, next_cursor, lost_by_server, ...)."""
    path = ROOT / "core" / "src" / "json.rs"
    if not path.is_file():
        return set()
    return set(re.findall(r'^        "([a-z_]+)" =>', path.read_text(encoding="utf-8"), re.M)) - {"version"}


def update(register: dict, now: dict[str, int]) -> dict:
    """Keep the calls that rose; one that fell stays until a removal names it."""
    removed = Counter(str(item.get("where", "")).strip() for item in register.get("removed", []))
    kept = dict(register.get("calls", {}))
    for key, have in now.items():
        if have > kept.get(key, 0) - removed[key]:
            kept[key] = have + removed[key]
    return dict(register, calls=dict(sorted(kept.items())))
