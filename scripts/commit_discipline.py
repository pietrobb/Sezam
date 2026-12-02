"""Commit discipline (docs/ROOT_CAUSE_PLAN.md section 5.2 and 6, review e443cbc P6).

Every commit after FLOOR carries in its message:

* the checklist of section 6: a line ``Checklist (docs/ROOT_CAUSE_PLAN.md
  section 6)`` followed by answers numbered 1. to 9.;
* either a reproducible red line ``Red on <sha>: <command>`` (the command
  fails on <sha>, the commit's parent; text after `` -> `` is a note),
  or ``No fix: <reason>`` for a commit that fixes nothing (docs, tooling);
* a commit that removes or changes an assert of the state machine oracle:
  ``Oracle narrowed: INV-<n> <what>`` and ``Mutant: <name>`` (range mode).

Modes:
  msg FILE                      check one message (the commit-msg hook)
  range BASE HEAD [--verify-red]  check every commit in BASE..HEAD (CI);
                                --verify-red also runs each red command on
                                its <sha>, with the commit's own test files,
                                and requires it to fail there (pytest exit 1;
                                a run past --timeout is no failure)
Enable the hook once per clone: git config core.hooksPath .githooks
"""
from __future__ import annotations

import argparse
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
MUTANT_LINE = re.compile(r"^Mutant: ([A-Z]+\d+)\s*$", re.M)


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


def oracle_problem(commit: str, text: str, repo: Path) -> str:
    """'' unless ``commit`` loosens an oracle assert without naming why."""
    try:
        before = _git("show", f"{commit}^:scripts/commit_discipline.py", cwd=repo)
    except subprocess.CalledProcessError:
        return ""
    if ORACLE_NARROWED not in before:
        return ""
    diff = _git("diff", "-U0", f"{commit}^", commit, "--", *ORACLE_FILES, cwd=repo)
    # CI run 46847081767: 440b17c removed a comment ('the settle asserts it')
    # with the exception it explained; a comment is not an assert.
    removed = [line for line in diff.splitlines()
               if line.startswith("-") and not line.startswith("---")
               and "assert" in line[1:].split("#", 1)[0]]
    if not removed:
        return ""
    if not ORACLE_LINE.search(text):
        return (f"it removes or changes an assert of the state machine oracle ({removed[0][1:].strip()[:60]}) "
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
    return ""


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
    changed = _git("diff", "--name-only", "--diff-filter=AM", f"{commit}^", commit, "--",
                   *TEST_DIRS, cwd=repo).split()
    work = Path(tempfile.mkdtemp(prefix="sezam-red-"))
    try:
        _git("worktree", "add", "--detach", str(work), full, cwd=repo)
        for path in changed:
            content = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=repo,
                                     check=True, capture_output=True).stdout
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_bytes(content)
        paths = [str(work / "src"), str(work)]
        if _git("diff", "--name-only", f"{commit}^", commit, "--", "core", cwd=repo).split():
            # The code before a commit to the shared core includes that core:
            # the installed one is the commit's own (CI installs HEAD's).
            subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--target",
                            str(work / ".sync-core"), str(work / "core" / "py")], check=True,
                           capture_output=True)
            paths.insert(0, str(work / ".sync-core"))
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths))
        try:
            done = subprocess.run([sys.executable, *argv[1:]], cwd=work, env=env,
                                  capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            # Slow is not red (capability run 448): a test for a hang bounds it itself.
            return f"'{command}' on {sha}: timed out after {timeout} s, no test failed"
        if done.returncode == 1:
            return ""
        tail = (done.stdout + done.stderr).strip().splitlines()[-3:]
        why = "it passes" if done.returncode == 0 else f"pytest exit {done.returncode} (not a test failure)"
        return f"'{command}' on {sha}: {why}: {' | '.join(tail)}"
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(work)], cwd=repo, capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


def check_range(base: str, head: str, repo: Path, verify: bool, timeout: int) -> list[str]:
    problems = []
    for commit in commits(base, head, repo):
        text = _git("log", "-1", "--format=%B", commit, cwd=repo)
        subject = text.splitlines()[0] if text else ""
        for problem in check_message(text):
            problems.append(f"{commit[:12]} {subject[:60]}: {problem}")
        if not SKIP_SUBJECT.match(subject) and (why := oracle_problem(commit, text, repo)):
            problems.append(f"{commit[:12]} {subject[:60]}: {why}")
        for sha, command in red_lines(text):
            if command_problem(command):
                continue  # check_message named it
            why = red_sha_problem(commit, sha, repo)
            if not why and verify:
                why = verify_red(commit, sha, command, repo, timeout)
            if why:
                problems.append(f"{commit[:12]} {subject[:60]}: {why}")
    return problems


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
    args = parser.parse_args(argv)
    if args.mode == "msg":
        problems = check_message(Path(args.file).read_text(encoding="utf-8"))
    else:
        repo = Path(_git("rev-parse", "--show-toplevel", cwd=Path.cwd()).strip())
        problems = check_range(args.base, args.head, repo, args.verify_red, args.timeout)
    for problem in problems:
        print(f"commit discipline: {problem}", file=sys.stderr)
    if problems:
        print("see docs/ROOT_CAUSE_PLAN.md section 6 and scripts/commit_discipline.py", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
