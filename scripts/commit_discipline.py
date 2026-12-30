"""Commit discipline (docs/ROOT_CAUSE_PLAN.md section 5.2 and 6, review e443cbc P6).

Every commit after FLOOR carries in its message:

* the checklist of section 6: a line ``Checklist (docs/ROOT_CAUSE_PLAN.md
  section 6)`` followed by answers numbered 1. to 9.;
* either a reproducible red line ``Red on <sha>: <command>`` (the command
  fails on <sha>, the commit's parent; text after `` -> `` is a note),
  or ``No fix: <reason>`` for a commit that fixes nothing (docs, tooling);
* a commit that loosens the state machine oracle (removes or changes an
  assert, adds an escape or changes a condition):
  ``Oracle narrowed: INV-<n> <what>`` and ``Mutant: <name>`` (range mode),
  and a red line on a test outside the oracle (its helpers count as oracle);
* ``No fix:`` only without product code (src/, server/, web/, mobile/lib/, core/).

Modes:
  msg FILE                      check one message (the commit-msg hook)
  range BASE HEAD [--verify-red]  check every commit in BASE..HEAD (CI);
                                --verify-red also runs each red command on
                                its <sha> and that tree's own sync core,
                                with the commit's own test files
                                (without product code: less the oracle's;
                                a "No fix:" that leaves the oracle alone may
                                show the parent's own tests failing),
                                and requires it to fail there (pytest exit 1;
                                a run past --timeout, or one failing only on
                                a name the code there lacks, is no failure)
  history HEAD                  range FLOOR HEAD without running red lines,
                                less what KNOWN_FILE lists (CI, every push)
Enable the hook once per clone: git config core.hooksPath .githooks
"""
from __future__ import annotations

import argparse
import atexit
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Commits up to and including this one predate the rule (R15-H3).
FLOOR = "4503b797082576d88b36ba2de0b387c4f3da1dbc"

CHECKLIST = re.compile(r"^Checklist \(docs/ROOT_CAUSE_PLAN\.md section 6\)", re.M)
RED = re.compile(r"^Red on ([0-9a-f]{7,40}): (\S.*)$", re.M)
NO_FIX = re.compile(r"^No fix: \S", re.M)
SKIP_SUBJECT = re.compile(r"^(Merge |Revert \")")
TEST_DIRS = ("tests", "mobile/test")
# pytest options whose value is the next argument.
VALUE_OPTIONS = {"-k", "-m", "-p", "-n", "-o", "-c", "-W", "--deselect", "--timeout", "--rootdir"}
# Review 10 section 5: <sha> is the commit's parent, the code right before
# the fix; on an older ancestor the test can fail for another reason. Only
# commits whose parent's copy of this script has the marker are held to it.
RED_ON_PARENT = "red-on-parent"
# Review 10 section 8.5: about 16 commits only loosened the state machine's
# oracle. One that removes or changes an assert there names the invariant it
# narrows and a mutant (in its own scripts/mutants.py) the oracle still kills.
# Held to it like RED_ON_PARENT: commits whose parent's script has the marker.
ORACLE_NARROWED = "oracle-narrowed"
ORACLE_FILES = ("tests/test_sync_state_machine.py",)
ORACLE_LINE = re.compile(r"^Oracle narrowed: INV-\d+\b\S*\s+\S", re.M)
MUTANT_LINE = re.compile(r"^Mutant: ([A-Z]+\d+[a-z]?)\s*$", re.M)
# Review 11 part 5.5: 32ffff8 and ddb8b09 loosened the oracle through
# exceptions (a skipped event, a caught error, a wider accepted refusal), not
# by removing an assert, and named no mutant. An added escape or a changed
# condition loosens it too; held to it like RED_ON_PARENT.
ORACLE_EXCEPTIONS = "oracle-exceptions"
ESCAPE = re.compile(r"^\s*(continue|return|return None|pass)\s*$|^\s*except\b|\bpytest\.(skip|xfail)\(")
CONDITION = re.compile(r"^\s*(if|elif|while|except)\b")
# Review 11 part 5.5 (519737e): a red whose every failure is a name the code
# before does not have (an import, a module attribute, a page function the
# test looks up) shows the name is new, not that the code was wrong.
MISSING_NAME = re.compile(
    r"ImportError: cannot import name|ModuleNotFoundError: No module named"
    r"|AttributeError: (module|type object) '[^']+' has no attribute"
    r"|NameError: name '[^']+' is not defined|ValueError: substring not found"
    r"|ReferenceError: \w+ is not defined")
SUMMARY = re.compile(r"^(?:FAILED|ERROR) \S+(?: - (.*))?$", re.M)
# Review 12 of d70aba5 (process): a red failing only on `assert hasattr(...)`
# (or a getattr with a default, or an attribute an object lacks) also shows
# a new name. The summary line says only 'assert False'; the traceback's E
# lines say why. Held to it like RED_ON_PARENT (marker "name-probe").
NAME_PROBE_MARK = "name-probe"
FAILURE = re.compile(r"^_{3,} (.+?) _{3,}$", re.M)
NAME_PROBE = re.compile(
    r"^E\s+\+\s+where \S+ = (?:hasattr\(|getattr\([^\n]*, None\)$)"
    r"|^E\s+AttributeError: '(?!NoneType')[^']+' object has no attribute", re.M)
# Review 12 of d70aba5 (process): an assert removed from a module the state
# machine imports (tests/<helper>.py) loosens the oracle too (marker
# "oracle-helpers"); a narrowed oracle carries a red on a test outside it
# (recommendation 2, marker "oracle-attack"); "No fix:" changes no product
# code (marker "no-fix-product").
ORACLE_HELPERS = "oracle-helpers"
ORACLE_ATTACK = "oracle-attack"
HELPER_IMPORT = re.compile(r"^from tests(?:\.(\w+))? import ([\w, ]+?)(?: as \w+)?\s*(?:#.*)?$", re.M)
NO_FIX_PRODUCT = "no-fix-product"
PRODUCT = ("src/", "server/", "web/", "mobile/lib/", "core/", "Dockerfile", "compose.yaml",
           "pyproject.toml", "uv.lock")
# Review 11 part 5.5: CI checked the pushed range only, so a commit breaking
# the rule (749fe16) stayed on main once a later push passed. The whole
# history after FLOOR is checked (mode history); main cannot be rewritten, so
# what commits up to KNOWN_UNTIL broke is listed in KNOWN_FILE, and only those.
KNOWN_UNTIL = "de4a8891cfab8b632af9c27683d734d7a7bb7523"
KNOWN_FILE = Path(__file__).with_name("commit_discipline_known.txt")


def check_message(text: str) -> list[str]:
    """What the message lacks ([] when it follows the rule)."""
    lines = [line for line in text.splitlines() if not line.startswith("#")]
    text = "\n".join(lines)
    if lines and SKIP_SUBJECT.match(lines[0]):
        return []
    problems = []
    found = CHECKLIST.search(text)
    if not found:
        problems.append("no 'Checklist (docs/ROOT_CAUSE_PLAN.md section 6)' line")
    else:
        after = text[found.end():]
        missing = [n for n in range(1, 10) if not re.search(rf"^{n}\. \S", after, re.M)]
        if missing:
            problems.append(f"checklist answers missing: {', '.join(map(str, missing))}")
    if not RED.search(text) and not NO_FIX.search(text):
        problems.append("no 'Red on <sha>: <command>' line (or 'No fix: <reason>')")
    # CI run 45104077580: the hook took any text after 'Red on <sha>:' (a
    # flutter command, a test path, prose) and only CI, after the push,
    # found 40 red lines it could not run.
    problems += [why for _, command in red_lines(text) if (why := command_problem(command))]
    return problems


def command_problem(command: str) -> str:
    """'' when CI can run ``command`` as a red line."""
    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        return f"red command does not parse ({exc}): {command}"
    if argv[:3] != ["python", "-m", "pytest"]:
        return f"red command is not 'python -m pytest ...': {command}"
    # CI run 45294894211: a red line wrapped onto the next line left CI a
    # bare 'python -m pytest -q' (the whole suite, timed out), a dangling
    # '-k' or '->', or prose as test paths.
    if "->" in argv:
        return f"red command has '->' without the note on the same line: {command}"
    paths, args = [], iter(argv[3:])
    for arg in args:
        if arg in VALUE_OPTIONS:
            if next(args, None) is None:
                return f"red command ends with {arg} and no value (wrapped line?): {command}"
        elif not arg.startswith("-"):
            paths.append(arg)
    if not paths:
        return f"red command names no test file (wrapped line?): {command}"
    if bad := [p for p in paths if not p.startswith("tests/") or len(p) == len("tests/")]:
        return f"red command argument is not a test path under tests/ ({bad[0]}): {command}"
    return ""


def red_lines(text: str) -> list[tuple[str, str]]:
    return [(sha, command.split(" -> ")[0].strip()) for sha, command in RED.findall(text)]


def _git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def commits(base: str, head: str, repo: Path) -> list[str]:
    """BASE..HEAD oldest first, without merges and without FLOOR's history."""
    listed = _git("rev-list", "--reverse", "--no-merges", f"{base}..{head}", cwd=repo).split()
    try:
        _git("cat-file", "-e", f"{FLOOR}^{{commit}}", cwd=repo)
    except subprocess.CalledProcessError:
        return listed  # another history (tests)
    old = set(_git("rev-list", FLOOR, cwd=repo).split())
    return [c for c in listed if c not in old]


def red_sha_problem(commit: str, sha: str, repo: Path) -> str:
    """'' when ``sha`` is ``commit``'s parent (or the rule is newer than it)."""
    try:
        parent = _git("rev-parse", "--verify", f"{commit}^", cwd=repo).strip()
        before = _git("show", f"{parent}:scripts/commit_discipline.py", cwd=repo)
    except subprocess.CalledProcessError:
        return ""  # a root commit, or no rule before it
    if RED_ON_PARENT not in before:
        return ""
    try:
        full = _git("rev-parse", "--verify", f"{sha}^{{commit}}", cwd=repo).strip()
    except subprocess.CalledProcessError:
        return f"red sha {sha} is not a commit here"
    if full != parent:
        return f"red sha {sha} is not the commit's parent {parent[:12]}"
    return ""


def loosened(diff: str, exceptions: bool) -> list[str]:
    """Code lines of an -U0 oracle diff that loosen it: a removed or changed
    assert; with ``exceptions`` also an added escape (continue, a bare
    return, except, pytest.skip) or a changed condition (if/elif/except)."""
    out = []
    for hunk in re.split(r"^@@.*$", diff, flags=re.M)[1:]:
        # CI run 46847081767: 440b17c removed a comment ('the settle asserts
        # it') with the exception it explained; a comment is not an assert.
        def code(sign: str) -> list[str]:
            return [c for line in hunk.splitlines() if line.startswith(sign) and not line.startswith(sign * 3)
                    if (c := line[1:].split("#", 1)[0].rstrip()).strip()]
        removed, added = code("-"), code("+")
        out += [line for line in removed if "assert" in line]
        if exceptions:
            out += [line for line in added if ESCAPE.search(line)]
            if any(CONDITION.match(line) for line in added):
                out += [line for line in removed if CONDITION.match(line)]
    return out


def oracle_helpers(source: str) -> set[str]:
    """tests/<module>.py the state machine imports, other than test files."""
    names = set()
    for module, imported in HELPER_IMPORT.findall(source):
        names |= {module} if module else {n.strip() for n in imported.split(",")}
    return {f"tests/{n}.py" for n in names if n and not n.startswith("test_")}


def oracle_files(commit: str, before: str, repo: Path) -> list[str]:
    """The oracle as of ``commit``'s parent and ``commit``: the state machine
    and, when the parent's rule has ORACLE_HELPERS, the helpers it imports."""
    files = set(ORACLE_FILES)
    if ORACLE_HELPERS in before:
        for rev in (f"{commit}^", commit):
            for path in ORACLE_FILES:
                try:
                    files |= oracle_helpers(_git("show", f"{rev}:{path}", cwd=repo))
                except subprocess.CalledProcessError:
                    pass
    return sorted(files)


def product_paths(paths: list[str]) -> list[str]:
    return [p for p in paths if p.startswith(PRODUCT) and "/tests/" not in p and "/test/" not in p]


def no_fix_problem(text: str, paths: list[str]) -> str:
    """'' unless a 'No fix:' message (no red line) comes with product code."""
    if RED.search(text) or not NO_FIX.search(text):
        return ""
    if changed := product_paths(paths):
        return f"'No fix:' but changes product code ({changed[0]}); a fix carries 'Red on <sha>: <command>'"
    return ""


def oracle_problem(commit: str, text: str, repo: Path) -> str:
    """'' unless ``commit`` loosens the oracle without naming why."""
    try:
        before = _git("show", f"{commit}^:scripts/commit_discipline.py", cwd=repo)
    except subprocess.CalledProcessError:
        return ""
    if ORACLE_NARROWED not in before:
        return ""
    files = oracle_files(commit, before, repo)
    diff = _git("diff", "-U0", f"{commit}^", commit, "--", *files, cwd=repo)
    removed = loosened(diff, exceptions=ORACLE_EXCEPTIONS in before)
    if not removed:
        return ""
    if not ORACLE_LINE.search(text):
        return (f"it loosens the state machine oracle ({removed[0].strip()[:60]}) "
                f"without 'Oracle narrowed: INV-<n> <what>'")
    names = MUTANT_LINE.findall(text)
    if not names:
        return "an oracle narrowed without 'Mutant: <name>' (a mutant in scripts/mutants.py it still kills)"
    try:
        mutants = _git("show", f"{commit}:scripts/mutants.py", cwd=repo)
    except subprocess.CalledProcessError:
        mutants = ""
    missing = [n for n in names if f'"{n}", ' not in mutants]
    if missing:
        return f"mutant {missing[0]} is not in scripts/mutants.py of this commit"
    if ORACLE_ATTACK in before:
        attacked = [p for _, command in red_lines(text) if not command_problem(command)
                    for p in shlex.split(command)[3:] if p.startswith("tests/")
                    and p.split("::")[0] not in files]
        if not attacked:
            return ("an oracle narrowed without its attacking test: a 'Red on <sha>' line on a test "
                    "outside the oracle, failing on the parent, for what the narrowing relies on")
    return ""


def _rule_before(commit: str, repo: Path) -> str:
    try:
        return _git("show", f"{commit}^:scripts/commit_discipline.py", cwd=repo)
    except subprocess.CalledProcessError:
        return ""


def probes_only_names(stdout: str, before: str) -> bool:
    """Every failure of a pytest run (its traceback's E lines) is a probe for
    a name: hasattr, getattr with a default, or an attribute an object lacks."""
    if NAME_PROBE_MARK not in before:
        return False
    stdout = stdout.split(" short test summary info ", 1)[0]
    bodies = FAILURE.split(stdout)[2::2]
    errors = ["\n".join(line for line in body.splitlines() if line.startswith("E ")) for body in bodies]
    return bool(errors) and all(MISSING_NAME.search(e) or NAME_PROBE.search(e) for e in errors)


# core/'s git tree -> the directory its binding was built into, once per run.
_CORES: dict[str, str] = {}


def _core_tree(rev: str, repo: Path) -> str:
    """The git tree of core/ at ``rev``, '' without one."""
    done = subprocess.run(["git", "rev-parse", "--verify", "-q", f"{rev}:core"], cwd=repo,
                          capture_output=True, text=True)
    return done.stdout.strip() if done.returncode == 0 else ""


def _core_of(rev: str, work: Path, repo: Path) -> str:
    """The sync core as of ``rev`` (checked out in ``work``), for the front of
    PYTHONPATH: the installed one is HEAD's (CI builds it so).

    R15 #428: a red of a change to core/ ran on the fixed core and passed.
    CI run of 49e1fe4: the red of a commit that leaves core/ alone ran with
    a core changed only later, which refused what that commit's own code
    sends it. So the code before a commit always brings the core of its tree."""
    tree = _core_tree(rev, repo)
    if tree not in _CORES:
        target = tempfile.mkdtemp(prefix="sezam-core-")
        atexit.register(shutil.rmtree, target, ignore_errors=True)
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--target", target,
                        str(work / "core" / "py")], check=True, capture_output=True)
        _CORES[tree] = target
    return _CORES[tree]


def verify_red(commit: str, sha: str, command: str, repo: Path, timeout: int) -> str:
    """'' when ``command`` fails on ``sha`` with the test files as of ``commit``."""
    try:
        full = _git("rev-parse", "--verify", f"{sha}^{{commit}}", cwd=repo).strip()
    except subprocess.CalledProcessError:
        return f"red sha {sha} is not a commit here"
    if _git("merge-base", full, commit, cwd=repo).strip() != full:
        return f"red sha {sha} is not an ancestor of {commit[:12]}"
    if why := command_problem(command):
        return why
    argv = shlex.split(command, posix=True)
    # The commit's tests (added or changed under tests/, and the phone's
    # mobile/test/ a red line runs through _phone, 3c239f3) on the code before it.
    changed, repairs = _git("diff", "--name-only", "--diff-filter=AM", f"{commit}^", commit, "--",
                            *TEST_DIRS, cwd=repo).split(), False
    touched = _git("diff", "--name-only", f"{commit}^", commit, cwd=repo).split()
    if not product_paths(touched):
        # Capability run 871: without product code the code before is the
        # same; the red runs on the parent's oracle, what it let through.
        oracle = set(oracle_files(commit, _rule_before(commit, repo), repo))
        # eda22a1: a commit that only repairs a broken test is red with the
        # parent's test, never with its own. It claims no fix, so it needs no
        # red line; one it gives is still run and has to fail.
        repairs = not oracle & set(touched) and bool(NO_FIX.search(_git("log", "-1", "--format=%B", commit, cwd=repo)))
        changed = [path for path in changed if path not in oracle]
    work = Path(tempfile.mkdtemp(prefix="sezam-red-"))
    try:
        _git("worktree", "add", "--detach", str(work), full, cwd=repo)
        for path in changed:
            content = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=repo,
                                     check=True, capture_output=True).stdout
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_bytes(content)
        paths = [str(work / "src"), str(work)]
        if _core_tree(full, repo) and _core_tree(full, repo) != _core_tree("HEAD", repo):
            paths.insert(0, _core_of(full, work, repo))
        # COLUMNS: the summary lines whole, with the error they name.
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths), COLUMNS="100000")
        try:
            for own_tests in (True, False):
                # --tb=short last: the E lines of each failure, whatever the command asks.
                done = subprocess.run([sys.executable, *argv[1:], "-rfE", "--tb=short"], cwd=work, env=env,
                                      capture_output=True, text=True, timeout=timeout)
                if not (own_tests and repairs and done.returncode == 0):
                    break
                _git("checkout", "-q", "--force", full, cwd=work)
                _git("clean", "-q", "-f", "-d", "--", *TEST_DIRS, cwd=work)
        except subprocess.TimeoutExpired:
            # Slow is not red (capability run 448): a test for a hang bounds it itself.
            return f"'{command}' on {sha}: timed out after {timeout} s, no test failed"
        if done.returncode == 1:
            reasons = SUMMARY.findall(done.stdout)
            if reasons and all(MISSING_NAME.search(reason) for reason in reasons):
                return f"'{command}' on {sha}: fails only on a name the code there lacks ({reasons[0][:80]})"
            if probes_only_names(done.stdout, _rule_before(commit, repo)):
                return f"'{command}' on {sha}: fails only on a name the code there lacks (hasattr/getattr)"
            return ""
        tail = (done.stdout + done.stderr).strip().splitlines()[-3:]
        why = "it passes" if done.returncode == 0 else f"pytest exit {done.returncode} (not a test failure)"
        return f"'{command}' on {sha}: {why}: {' | '.join(tail)}"
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(work)], cwd=repo, capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


def problems_in(base: str, head: str, repo: Path, verify: bool, timeout: int) -> list[tuple[str, str, str]]:
    """(commit, subject, problem) for every commit in BASE..HEAD."""
    problems = []
    for commit in commits(base, head, repo):
        text = _git("log", "-1", "--format=%B", commit, cwd=repo)
        subject = text.splitlines()[0] if text else ""
        found = check_message(text)
        if not SKIP_SUBJECT.match(subject) and (why := oracle_problem(commit, text, repo)):
            found.append(why)
        if not SKIP_SUBJECT.match(subject) and NO_FIX_PRODUCT in _rule_before(commit, repo):
            paths = _git("diff", "--name-only", f"{commit}^", commit, cwd=repo).split()
            if why := no_fix_problem(text, paths):
                found.append(why)
        for sha, command in red_lines(text):
            if command_problem(command):
                continue  # check_message named it
            why = red_sha_problem(commit, sha, repo)
            if not why and verify:
                why = verify_red(commit, sha, command, repo, timeout)
            if why:
                found.append(why)
        problems += [(commit, subject, why) for why in found]
    return problems


def known_problems() -> set[tuple[str, str]]:
    """KNOWN_FILE: '<sha> <problem>' per line."""
    if not KNOWN_FILE.is_file():
        return set()
    lines = KNOWN_FILE.read_text(encoding="utf-8").splitlines()
    return {(sha, why) for sha, _, why in (line.partition(" ") for line in lines if line.strip())}


def check_range(base: str, head: str, repo: Path, verify: bool, timeout: int) -> list[str]:
    found = problems_in(base, head, repo, verify, timeout)
    known = known_problems()
    if known and found:
        try:
            # Only a commit up to KNOWN_UNTIL is ever waived.
            until = set(_git("rev-list", KNOWN_UNTIL, cwd=repo).split())
        except subprocess.CalledProcessError:
            until = set()  # another history (tests)
        known = {k for k in known if k[0] in until}
    return [f"{commit[:12]} {subject[:60]}: {why}" for commit, subject, why in found if (commit, why) not in known]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    one = sub.add_parser("msg")
    one.add_argument("file")
    many = sub.add_parser("range")
    many.add_argument("base")
    many.add_argument("head")
    many.add_argument("--verify-red", action="store_true")
    many.add_argument("--timeout", type=int, default=600)
    whole = sub.add_parser("history")
    whole.add_argument("head")
    args = parser.parse_args(argv)
    if args.mode == "msg":
        text = Path(args.file).read_text(encoding="utf-8")
        problems = check_message(text)
        if not SKIP_SUBJECT.match(text):
            # The hook runs before the commit: what is staged is what it changes.
            try:
                staged = _git("diff", "--cached", "--name-only", cwd=Path.cwd()).split()
            except subprocess.CalledProcessError:
                staged = []  # a message checked outside a repository
            text = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
            if why := no_fix_problem(text, staged):
                problems.append(why)
    else:
        repo = Path(_git("rev-parse", "--show-toplevel", cwd=Path.cwd()).strip())
        if args.mode == "history":
            problems = check_range(FLOOR, args.head, repo, False, 0)
        else:
            problems = check_range(args.base, args.head, repo, args.verify_red, args.timeout)
    for problem in problems:
        print(f"commit discipline: {problem}", file=sys.stderr)
    if problems:
        print("see docs/ROOT_CAUSE_PLAN.md section 6 and scripts/commit_discipline.py", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
