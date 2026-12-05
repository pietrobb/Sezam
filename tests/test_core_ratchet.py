"""U8 (docs/CORE_UNIFICATION.md, rule 7): the ratchet. Every rule of
sezam-sync-core is an operation of core/src/json.rs (and the `run`/`ask`
tables it chains to). A function on the desktop, the server, the page or the
phone named after one, in snake_case or camelCase, with or without the
`team_log_`/`authority_` prefix, must be a thin wrapper: its body calls the
core's entry point, or a function that reaches it (CoreReach). A copy of a
rule written again on any side under the rule's name fails here; one under
another name fails tests/test_core_differential.py (R11-P2-2).
"""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent

SIDES = (
    ("src/sezam", "*.py"),
    ("server/app", "*.py"),
    ("web/static/js", "*.js"),
    ("mobile/lib", "*.dart"),
)

# The same name, another thing - never a copy of the core's rule. (sync_rekey's
# current_key walks the removal archives through the core's rekey_archive, so
# CoreReach no longer counts it.)
NOT_THE_RULE: dict[tuple[str, str], str] = {}

DEFINITION = {
    ".py": r"^[ \t]*def ({0})\(",
    ".js": r"^[ \t]*(?:async\s+)?function\*?\s+({0})\s*\(|^[ \t]*(?:const|let)\s+({0})\s*=\s*(?:async\s*)?"
    r"(?:\([^)]*\)|\w+)\s*=>",
    ".dart": r"^[ \t]*(?:static\s+)?(?!(?:return|await|new|throw|else|yield|final|var)\b)"
    r"(?:[A-Za-z_][\w<>?,\[\]]*(?:<[^>]*>)?\??\s+)({0})\s*(?:<[^>]*>)?\(",
}

# The core's entry points on each side: sync_core.call / SezamSyncCore.call|answer /
# syncCore, and the team log wrapper modules (sezam.teamlog, SezamTeamLog),
# whose own functions this ratchet checks. Review 11 R11-P2-2: any call(,
# ask(, answer(, _core( or _call( counted, so a copy calling any helper of
# that name passed; a helper counts now only when it reaches an entry point
# itself (CoreReach).
CALLS_CORE = re.compile(
    r"sync_core\.call\(|SezamSyncCore\.(?:call|answer)\(|\bsyncCore\(|\bteamlog\.[a-z_]+\(|SezamTeamLog\.[A-Za-z]+\("
)

ANY_NAME = r"[A-Za-z_]\w*"
# A call, a method call (state.ask(...) on the phone) included.
CALLED = re.compile(r"(?<!\w)\.?([A-Za-z_]\w*)\s*\(")
PY_IMPORT = re.compile(r"^[ \t]*from\s+(\.*[\w.]*)\s+import\s+(\([^)]*\)|[^\n]*)", re.M)


def _definitions(path: pathlib.Path, text: str) -> dict[str, list[str]]:
    """Each function defined in ``text`` -> the bodies defined under that name."""
    out: dict[str, list[str]] = {}
    for m in re.finditer(DEFINITION[path.suffix].format(ANY_NAME), text, re.M):
        name = next(g for g in m.groups() if g)
        out.setdefault(name, []).append(_body(text, m.start(), path.suffix))
    return out


def _py_imports(path: pathlib.Path, text: str) -> dict[str, pathlib.Path]:
    """Names imported with ``from <module of this tree> import ...`` -> the module file."""
    out = {}
    for m in PY_IMPORT.finditer(text):
        module, names = m.group(1), m.group(2)
        dots = len(module) - len(module.lstrip("."))
        if dots:
            base = path.parent
            for _ in range(dots - 1):
                base = base.parent
            parts = [p for p in module.lstrip(".").split(".") if p]
        else:
            parts = module.split(".")
            if parts[0] == "sezam":
                base = ROOT / "src"
            elif parts[0] == "app":
                base = ROOT / "server"
            else:
                continue
        target = base.joinpath(*parts)
        for name in re.findall(r"\b([A-Za-z_]\w*)\b(?:\s+as\s+([A-Za-z_]\w*))?", re.sub(r"#[^\n]*", "", names)):
            original, alias = name
            if original in {"import", "as", "noqa"}:
                continue
            module_file = target.with_suffix(".py")
            if not module_file.is_file():
                module_file = target / original
                module_file = module_file.with_suffix(".py") if not (module_file / "__init__.py").is_file() else module_file / "__init__.py"
                if not module_file.is_file():
                    module_file = (target / "__init__.py") if (target / "__init__.py").is_file() else None
            if module_file is not None:
                out[alias or original] = (module_file, original)
    return out


class CoreReach:
    """Which functions of a side reach the core: a body with an entry point
    (CALLS_CORE), or one calling a function of the same file - or, on the
    desktop and server, one imported from a module of the tree - that does."""

    def __init__(self) -> None:
        self._files: dict[pathlib.Path, tuple[dict[str, list[str]], dict]] = {}
        self._memo: dict[tuple[pathlib.Path, str], bool] = {}

    def _file(self, path: pathlib.Path, text: str | None = None):
        if path not in self._files:
            text = text if text is not None else path.read_text(encoding="utf-8", errors="replace")
            imports = _py_imports(path, text) if path.suffix == ".py" else {}
            self._files[path] = (_definitions(path, text), imports)
        return self._files[path]

    def body_reaches(self, path: pathlib.Path, body: str, text: str | None = None) -> bool:
        if CALLS_CORE.search(body):
            return True
        defs, imports = self._file(path, text)
        for callee in set(CALLED.findall(body)):
            if callee in defs and self.reaches(path, callee):
                return True
            if callee in imports:
                module_file, original = imports[callee]
                if module_file != path and self.reaches(module_file, original):
                    return True
        return False

    def reaches(self, path: pathlib.Path, name: str) -> bool:
        key = (path, name)
        if key not in self._memo:
            self._memo[key] = False  # a cycle reaches nothing by itself
            defs, imports = self._file(path)
            if name in defs:
                self._memo[key] = any(self.body_reaches(path, b) for b in defs[name])
            elif name in imports and imports[name][0] != path:
                self._memo[key] = self.reaches(*imports[name])
        return self._memo[key]


def core_operations(root: pathlib.Path = ROOT) -> set[str]:
    ops: set[str] = set()
    for path in (root / "core" / "src").rglob("*.rs"):
        text = path.read_text(encoding="utf-8")
        for table in re.finditer(
            r"^(?:pub(?:\(crate\))? )?fn (?:run\(op: &str|ask\(state: &State, name: &str)[^\n]*\n(.*?)^}",
            text,
            re.M | re.S,
        ):
            body = table.group(1)
            for arm in re.findall(
                r'^\s*((?:"[a-z][a-z0-9_]*"\s*\|\s*)*"[a-z][a-z0-9_]*")\s*=>',
                body,
                re.M,
            ):
                ops.update(re.findall(r'"([a-z0-9_]+)"', arm))
            ops.update(re.findall(r'op != "([a-z0-9_]+)"', body))
    return ops


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(word.title() for word in rest)


def rule_names(ops: set[str]) -> dict[str, str]:
    names = {}
    for op in ops:
        for name in {op, op.removeprefix("team_log_"), op.removeprefix("authority_")}:
            names[name] = names[_camel(name)] = op
    return names


def _body(text: str, start: int, suffix: str) -> str:
    if suffix == ".py":
        lines = text[start:].split("\n")
        indent = len(lines[0]) - len(lines[0].lstrip())
        out = [lines[0]]
        for line in lines[1:]:
            if (
                line.strip()
                and len(line) - len(line.lstrip()) <= indent
                and not line.lstrip().startswith((")", "]"))
            ):
                break
            out.append(line)
        return "\n".join(out)
    depth, braced = 0, False
    for i in range(start, len(text)):
        c = text[i]
        if c in "({[":
            depth += 1
            braced = braced or c == "{"
        elif c in ")}]":
            depth -= 1
            if depth == 0 and c == "}" and braced:
                return text[start : i + 1]
        elif c == ";" and depth == 0:
            return text[start : i + 1]
    return text[start:]


def copies_in(
    path: pathlib.Path, text: str, names: dict[str, str], reach: CoreReach | None = None
) -> list[str]:
    """`name (op) line` of each definition in ``text`` named after a core
    rule whose body does not reach the core."""
    reach = reach or CoreReach()
    reach._file(path, text)
    pattern = DEFINITION[path.suffix]
    alternatives = "|".join(sorted(map(re.escape, names), key=len, reverse=True))
    found = []
    for m in re.finditer(pattern.format(alternatives), text, re.M):
        name = next(g for g in m.groups() if g)
        body = _body(text, m.start(), path.suffix)
        if reach.body_reaches(path, body[m.end() - m.start() :]):
            continue
        found.append(
            f"{name} ({names[name]}) line {text[: m.start()].count(chr(10)) + 1}"
        )
    return found


def _sources():
    for side, glob in SIDES:
        for path in sorted((ROOT / side).rglob(glob)):
            if "vendor" not in path.parts:
                yield path


def test_the_core_has_its_operations():
    ops = core_operations()
    # A parser that silently found nothing would pass every side.
    assert len(ops) > 90, len(ops)
    for op in (
        "team_log_replay",
        "authority_write_refusal",
        "key_voucher_vouched",
        "aad",
        "team_log_local_refusal",
        "team_log_anchor_pin",
        "resolve_change",
        "is_admin",
        "may_write",
        "revive_folders",
        "team_log_rotated_seals",
        "key_ring",  # capability review 716
        "key_ring_checks",
        "team_log_head_check",  # #480 port: R17 T4
        "team_log_none_held",  # R17 T2
        "equivocation_warning",
    ):
        assert op in ops, op


# Rules every client applies, so every client must call (capability review
# 719): one wired into some clients only leaves the others on their own code.
EVERY_CLIENT = (
    "team_log_none_held",
    "equivocation_warning",
    "team_log_head_check",
    "key_ring_checks",
    "key_ring",
)
CLIENTS = {"desktop": "src/sezam", "web": "web/static/js", "phone": "mobile/lib"}


def test_every_client_calls_the_rules_each_applies():
    ops = core_operations()
    texts = {
        client: [
            p.read_text(encoding="utf-8", errors="replace")
            for p in _sources()
            if p.relative_to(ROOT).as_posix().startswith(side + "/")
        ]
        for client, side in CLIENTS.items()
    }
    missing = [
        f"{op} on the {client}"
        for op in EVERY_CLIENT
        for client, sources in texts.items()
        if not any(re.search(rf"""['"]{op}['"]""", t) for t in sources)
    ]
    assert all(op in ops for op in EVERY_CLIENT)
    assert not missing, "a core rule not called by every client:\n" + "\n".join(missing)


def test_no_side_writes_a_core_rule_again():
    names = rule_names(core_operations())
    copies = []
    wrappers = 0
    reach = CoreReach()
    for path in _sources():
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        wrappers += len(
            re.findall(
                DEFINITION[path.suffix].format("|".join(map(re.escape, names))),
                text,
                re.M,
            )
        )
        copies += [
            f"{rel}: {c}"
            for c in copies_in(path, text, names, reach)
            if (rel, c.split(" ")[0]) not in NOT_THE_RULE
        ]
    assert wrappers > 100, wrappers
    assert not copies, (
        "a core rule is written again outside a thin wrapper:\n" + "\n".join(copies)
    )


def test_every_exception_still_names_a_definition():
    names = rule_names(core_operations())
    for (rel, name), why in NOT_THE_RULE.items():
        assert why
        path = ROOT / rel
        assert any(
            c.startswith(f"{name} ")
            for c in copies_in(path, path.read_text(encoding="utf-8"), names)
        ), rel


# Proof the ratchet bites: a rule written again in a real file of each side.
INSERTED = {
    "src/sezam/vault/team_log_state.py": "\n\ndef is_admin(state, user_id):\n    return user_id in state.admins\n",
    "server/app/auth.py": "\n\ndef auth_challenge_message(challenge, current_key=False):\n"
    "    return b'sezam-auth-v1' + bytes(challenge)\n",
    "web/static/js/app.js": "\nfunction mayWrite(state, userId, folder) {\n"
    "    return state.members[userId]?.level === 'write';\n}\n",
    "web/static/js/teamlog.js": "\nconst forkFollows = (cause) => ['went_back', 'differs'].includes(cause);\n",
    "mobile/lib/services/vault_service.dart": "\nbool localRefusal(String? anchor, String? held) {\n"
    "  return anchor != null && held != null && anchor != held;\n}\n",
    "mobile/lib/services/team_log.dart": "\nString recordHash(Map<String, Object?> record) =>\n"
    "    sha256.convert(utf8.encode(jsonEncode(record))).toString();\n",
}

# R11-P2-2: a copy through a helper named call/ask/answer of its own, which
# the old CALLS_CORE took for a call into the core.
THROUGH_A_HELPER = {
    "src/sezam/vault/sync_vouchers.py": "\n\ndef _call(value):\n    return value\n\n\n"
    "def may_write(state, folder, user_id):\n    return _call(state.members[user_id].level == 'write')\n",
    "web/static/js/app.js": "\nfunction answer(value) { return value; }\n"
    "function isStale(state, folder) { return answer(!!state.stale[folder]); }\n",
    "mobile/lib/services/vault_service.dart": "\nbool _call(bool value) => value;\n"
    "bool isAdmin(Map<String, Object?> state, String userId) => _call(state['admins'] == userId);\n",
}


def test_a_copy_inserted_on_each_side_fails():
    names = rule_names(core_operations())
    for rel, copy in [*INSERTED.items(), *THROUGH_A_HELPER.items()]:
        path = ROOT / rel
        text = path.read_text(encoding="utf-8")
        before = copies_in(path, text, names)
        after = copies_in(path, text + copy, names)
        assert len(after) == len(before) + 1, (rel, after)


# U6j: password_forms and Shamir stay on the platforms (rule 3); one vector
# file holds the copies alike, and each side's test reads it.
SHARED_VECTORS = {
    "tests/vectors/password_forms.json": (
        "tests/test_password_forms_shamir_vectors.py",
        "mobile/test/password_forms_vectors_test.dart",
    ),
    "tests/vectors/shamir.json": ("tests/test_password_forms_shamir_vectors.py",),
}


def test_the_platform_rules_are_held_alike_by_vectors():
    for vectors, readers in SHARED_VECTORS.items():
        assert (ROOT / vectors).is_file(), vectors
        for reader in readers:
            assert pathlib.PurePosixPath(vectors).name in (ROOT / reader).read_text(
                encoding="utf-8"
            ), reader
