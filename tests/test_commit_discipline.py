"""scripts/commit_discipline.py and .githooks/commit-msg (review e443cbc P6):
the checklist of docs/ROOT_CAUSE_PLAN.md section 6 and a reproducible red line
in every commit, enforced by the hook and checked again in CI."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import commit_discipline as cd  # noqa: E402

CHECKLIST = "Checklist (docs/ROOT_CAUSE_PLAN.md section 6):\n" + "".join(
    f"{n}. answer {n}\n" for n in range(1, 10))


def _message(red: str = "Red on 1234567: python -m pytest -q tests/test_x.py -> 1 failed",
             checklist: str = CHECKLIST) -> str:
    return f"Fix the thing\n\nWhy.\n\n{red}\n\n{checklist}"


def test_a_message_with_the_checklist_and_a_red_line_passes():
    assert cd.check_message(_message()) == []
    assert cd.check_message(_message(red="No fix: documentation only")) == []


@pytest.mark.parametrize("message, problem", [
    (_message(checklist=""), "no 'Checklist"),
    (_message(checklist=CHECKLIST.replace("7. answer 7\n", "")), "answers missing: 7"),
    (_message(red=""), "no 'Red on"),
    (_message(red="Red on main: python -m pytest"), "no 'Red on"),  # a sha, not a branch
    (_message(red="No fix:"), "no 'Red on"),  # a reason
    ("Subject only\n", "no 'Checklist"),
    # CI run 45104077580: the hook took red lines CI cannot run.
    (_message(red="Red on 1234567: cd mobile && flutter test test/x_test.dart"), "not 'python -m pytest"),
    (_message(red="Red on 1234567: pytest tests/test_x.py"), "not 'python -m pytest"),
    (_message(red="Red on 1234567: tests/test_x.py::test_y (2 failed)"), "not 'python -m pytest"),
    (_message(red="Red on 1234567: none; a comment only."), "not 'python -m pytest"),
    (_message(red="Red on 1234567: SEZAM_X=1 python -m pytest tests/test_x.py"), "not 'python -m pytest"),
    (_message(red="Red on 1234567: python -m pytest \"tests/test_x.py"), "does not parse"),
    # CI run 45294894211: red lines wrapped onto the next line (R16 commits).
    (_message(red="Red on 1234567: python -m pytest -q\ntests/test_x.py -> 1 failed"), "names no test file"),
    (_message(red="Red on 1234567: python -m pytest -q tests/test_x.py ->"), "'->' without the note"),
    (_message(red="Red on 1234567: python -m pytest -q tests/test_x.py -k\nreseed"), "ends with -k"),
    (_message(red="Red on 1234567: python -m pytest -q tests (the final gate run) -> x"), "not a test path"),
    (_message(red="Red on 1234567: python -m pytest -q tests/"), "not a test path"),
])
def test_a_message_without_them_is_refused(message, problem):
    problems = cd.check_message(message)
    assert any(problem in p for p in problems), problems


def test_git_comment_lines_do_not_count():
    assert cd.check_message("Fix\n\n# Red on 1234567: python -m pytest\n# " + CHECKLIST) != []


def test_merges_and_reverts_need_no_checklist():
    assert cd.check_message("Merge branch 'x'\n") == []
    assert cd.check_message('Revert "Fix the thing"\n') == []


def test_the_note_after_the_arrow_is_not_part_of_the_command():
    assert cd.red_lines(_message()) == [("1234567", "python -m pytest -q tests/test_x.py")]


# --- a real repository: the hook and the range check ----------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git")


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false",
         "-c", f"core.hooksPath={repo / '.githooks'}", *args],
        cwd=repo, capture_output=True, text=True, check=check,
    )


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".githooks").mkdir()
    shutil.copy(ROOT / ".githooks" / "commit-msg", tmp_path / ".githooks" / "commit-msg")
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts" / "commit_discipline.py", tmp_path / "scripts")
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "calc.py").write_text("def double(x):\n    return x + x + 1\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "--no-verify", "-m", "base")
    return tmp_path


def _commit(repo: Path, message: str) -> subprocess.CompletedProcess:
    (repo / "msg.txt").write_text(message)
    _git(repo, "add", "src", "tests")
    return _git(repo, "commit", "-q", "-F", str(repo / "msg.txt"), check=False)


def _head(repo: Path, rev: str = "HEAD") -> str:
    return _git(repo, "rev-parse", rev).stdout.strip()


@needs_git
def test_the_hook_refuses_a_commit_without_the_checklist(repo):
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n")
    done = _commit(repo, "Fix double\n")
    assert done.returncode != 0
    assert "commit discipline" in done.stderr
    assert len(_git(repo, "rev-list", "HEAD").stdout.split()) == 1


@needs_git
def test_ci_runs_the_red_line_on_its_sha(repo):
    """A fix whose test fails on the commit before: the range check passes;
    a red line naming a sha where the test passes is refused."""
    base = _head(repo)
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n")
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import double\n\n\ndef test_double():\n    assert double(2) == 4\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py -> 1 failed")
                   ).returncode == 0
    fixed = _head(repo)
    assert cd.check_range(base, fixed, repo, verify=True, timeout=120) == []

    (repo / "tests" / "test_calc.py").write_text(
        "from calc import double\n\n\ndef test_double():\n    assert double(3) == 6\n")
    assert _commit(repo, _message(red=f"Red on {fixed[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    problems = cd.check_range(fixed, _head(repo), repo, verify=True, timeout=120)
    assert len(problems) == 1 and "it passes" in problems[0], problems


@needs_git
def test_a_phone_fix_runs_its_changed_dart_test_on_the_sha(repo):
    """3c239f3: the red line's pytest runs mobile/test/<x>.dart (through
    _phone); the commit changed that file, so the code before it is run with
    the commit's copy, not the older one that passes there."""
    (repo / "mobile" / "test").mkdir(parents=True)
    (repo / "mobile" / "test" / "judge_test.txt").write_text("expect 3\n")
    (repo / "tests" / "test_phone.py").write_text(
        "from pathlib import Path\n\n\ndef test_judge():\n"
        "    want = Path('mobile/test/judge_test.txt').read_text().split()[1]\n"
        "    assert Path('src/calc.py').read_text().count('x') == int(want)\n")
    _git(repo, "add", "mobile", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "phone test")
    base = _head(repo)
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n")
    (repo / "mobile" / "test" / "judge_test.txt").write_text("expect 2\n")
    _git(repo, "add", "mobile")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_phone.py")).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=True, timeout=120) == []


@needs_git
def test_ci_refuses_a_red_sha_that_is_not_an_ancestor(repo):
    base = _head(repo)
    (repo / "tests" / "test_calc.py").write_text("def test_x():\n    assert False\n")
    assert _commit(repo, _message(red="Red on deadbeef: python -m pytest -q tests/test_calc.py")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=True, timeout=120)
    assert len(problems) == 1 and "not a commit" in problems[0], problems


@needs_git
def test_the_red_sha_is_the_parent(repo):
    """Review 10 section 5: a red line on an older ancestor proved nothing about
    the code right before the fix. Commits from before the rule keep theirs."""
    base = _head(repo)
    (repo / "tests" / "test_calc.py").write_text("def test_x():\n    assert False\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    parent = _head(repo)
    (repo / "tests" / "test_more.py").write_text("def test_y():\n    assert False\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_more.py")).returncode == 0
    problems = cd.check_range(parent, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and f"not the commit's parent {parent[:12]}" in problems[0], problems
    assert cd.check_range(base, parent, repo, verify=False, timeout=120) == []

    script = repo / "scripts" / "commit_discipline.py"
    script.write_text(script.read_text().replace(cd.RED_ON_PARENT, "older-rule"))
    _git(repo, "add", "scripts")
    _git(repo, "commit", "-q", "--no-verify", "-m", "a script from before the rule")
    old = _head(repo)
    (repo / "tests" / "test_old.py").write_text("def test_z():\n    assert False\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_old.py")).returncode == 0
    assert cd.check_range(old, _head(repo), repo, verify=False, timeout=120) == []


@needs_git
def test_loosening_the_oracle_names_the_invariant_and_a_mutant(repo):
    """Review 10 section 8.5: a commit that only loosened the state machine's
    oracle went through like any other."""
    oracle = repo / "tests" / "test_sync_state_machine.py"
    oracle.write_text("def check(x):\n    assert x > 0\n    assert x < 9\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "oracle")
    base = _head(repo)
    oracle.write_text("def check(x):\n    assert x > 0\n")
    red = f"Red on {base[:9]}: python -m pytest -q tests/test_sync_state_machine.py"
    assert _commit(repo, _message(red=red)).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "Oracle narrowed: INV-" in problems[0], problems

    _git(repo, "reset", "-q", "--soft", base)
    note = "Oracle narrowed: INV-6 a write after a re-key may wait\n"
    assert _commit(repo, _message(red=note + red)).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "without 'Mutant:" in problems[0], problems

    _git(repo, "reset", "-q", "--soft", base)
    assert _commit(repo, _message(red=note + "Mutant: O99\n" + red)).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "O99 is not in scripts/mutants.py" in problems[0], problems

    _git(repo, "reset", "-q", "--soft", base)
    (repo / "scripts" / "mutants.py").write_text('MUTANTS = (Mutant(\n    "O99", "open", "src/x.py",),)\n')
    _git(repo, "add", "scripts")
    # Review 12 of d70aba5 (recommendation 2): with its own attacking test.
    (repo / "tests" / "test_waits.py").write_text("def test_waits():\n    assert False\n")
    red += f"\nRed on {base[:9]}: python -m pytest -q tests/test_waits.py"
    assert _commit(repo, _message(red=note + "Mutant: O99\n" + red)).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=False, timeout=120) == []

    oracle.write_text("def check(x):\n    assert x > 0\n    assert x < 9  # tighter elsewhere\n    assert x != 4\n")
    tightened = _head(repo)
    assert _commit(repo, _message(red=f"Red on {tightened[:9]}: python -m pytest -q tests/test_sync_state_machine.py")
                   ).returncode == 0
    assert cd.check_range(tightened, _head(repo), repo, verify=False, timeout=120) == []


@needs_git
def test_removing_an_exception_and_its_comment_does_not_loosen_the_oracle(repo):
    """CI run 46847081767 (440b17c): a commit dropped an exception to the
    oracle with its comment ('the settle asserts it'); the comment was taken
    for an assert and the stricter oracle for a looser one."""
    oracle = repo / "tests" / "test_sync_state_machine.py"
    oracle.write_text("def check(x, waits):\n    if waits:\n        # the settle asserts it\n"
                      "        return\n    assert x > 0\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "oracle")
    base = _head(repo)
    oracle.write_text("def check(x, waits):\n    assert x > 0\n")
    red = f"Red on {base[:9]}: python -m pytest -q tests/test_sync_state_machine.py"
    assert _commit(repo, _message(red=red)).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=False, timeout=120) == []


def _oracle_commit(repo: Path, before: str, after: str, message: str) -> str:
    oracle = repo / "tests" / "test_sync_state_machine.py"
    oracle.write_text(before)
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "oracle")
    base = _head(repo)
    oracle.write_text(after)
    assert _commit(repo, message).returncode == 0
    return base


@needs_git
@pytest.mark.parametrize("before, after", [
    # 32ffff8: an event the oracle checked is skipped on a new condition.
    ("def check(events):\n    for e in events:\n        assert e.ok\n",
     "def check(events):\n    for e in events:\n        if e.late:\n            continue\n        assert e.ok\n"),
    # 32ffff8: an error the oracle raised is taken as an answer.
    ("def invite(run):\n    run()\n",
     "def invite(run):\n    try:\n        run()\n    except RuntimeError:\n        return\n"),
    # ddb8b09: an accepted refusal covers one action more.
    ("def judge(error, action):\n    if error and action in ('save',):\n        return 'ok'\n    raise AssertionError(error)\n",
     "def judge(error, action):\n    if error and action in ('save', 'restore'):\n        return 'ok'\n    raise AssertionError(error)\n"),
])
def test_an_exception_added_to_the_oracle_loosens_it(repo, before, after):
    """Review 11 part 5.5: 32ffff8 and ddb8b09 loosened the state machine
    through exceptions (a skip, a caught error, a wider accepted refusal)
    and named no mutant; only a removed assert counted."""
    base = _oracle_commit(repo, before, after, _message(red="No fix: the oracle"))
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "Oracle narrowed: INV-" in problems[0], problems


@needs_git
def test_an_oracle_check_added_with_its_own_condition_does_not_loosen_it(repo):
    base = _oracle_commit(
        repo, "def check(x):\n    assert x > 0\n",
        "def check(x):\n    assert x > 0\n    if x > 5:\n        assert x != 7\n", _message(red="No fix: tighter"))
    assert cd.check_range(base, _head(repo), repo, verify=False, timeout=120) == []


@pytest.mark.parametrize("commit", ["32ffff89", "ddb8b097"])
def test_the_reviews_oracle_exceptions_are_loosenings(commit):
    """The two commits review 11 named, read by today's rule."""
    try:
        diff = cd._git("diff", "-U0", f"{commit}^", commit, "--", *cd.ORACLE_FILES, cwd=ROOT)
    except subprocess.CalledProcessError:
        pytest.skip(f"{commit} is not in this clone")
    assert cd.loosened(diff, exceptions=True)
    assert not cd.loosened(diff, exceptions=False)


@needs_git
def test_a_red_that_fails_only_on_a_missing_name_is_no_red(repo):
    """Review 11 part 5.5 (519737e): its test failed on the parent only
    because the page had no function of that name yet; that shows a new
    name, not wrong behaviour of the code before."""
    base = _head(repo)
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n\n\ndef triple(x):\n    return 3 * x\n")
    (repo / "tests" / "test_calc.py").write_text(
        "import calc\n\n\ndef test_triple():\n    assert calc.triple(2) == 6\n\n\n"
        "def test_imported():\n    from calc import triple\n    assert triple(1) == 3\n\n\n"
        "def test_page():\n    source = open('src/calc.py').read()\n    assert source.index('def triple(') >= 0\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=True, timeout=120)
    assert len(problems) == 1 and "only on a name" in problems[0], problems

    fixed = _head(repo)
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n\n\ndef triple(x):\n    return x\n")
    _git(repo, "add", "src")
    _git(repo, "commit", "-q", "--no-verify", "-m", "a wrong triple")
    wrong = _head(repo)
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n\n\ndef triple(x):\n    return 3 * x\n")
    assert _commit(repo, _message(red=f"Red on {wrong[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    assert cd.check_range(wrong, _head(repo), repo, verify=True, timeout=120) == []
    assert fixed != wrong


@needs_git
def test_known_problems_are_only_those_of_commits_up_to_known_until(repo, monkeypatch):
    """Review 11 part 5.5: CI checked the pushed range only, so 749fe16 (an
    oracle assert gone) stayed on main once a later push passed. The whole
    history is checked; main cannot be rewritten, so what commits up to
    KNOWN_UNTIL broke is listed, and nothing after it can be."""
    base = _head(repo)
    assert _commit(repo, "Old commit\n").returncode != 0  # the hook
    (repo / "tests" / "test_a.py").write_text("def test_a():\n    pass\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "old, no checklist")
    old = _head(repo)
    (repo / "tests" / "test_b.py").write_text("def test_b():\n    pass\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "new, no checklist")
    new = _head(repo)
    both = cd.check_range(base, new, repo, verify=False, timeout=120)
    assert len(both) == 4, both  # two problems each

    known = repo / "known.txt"
    lines = [f"{c} {why}" for c, _, why in cd.problems_in(base, new, repo, verify=False, timeout=120)]
    known.write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(cd, "KNOWN_FILE", known)
    monkeypatch.setattr(cd, "KNOWN_UNTIL", old)
    left = cd.check_range(base, new, repo, verify=False, timeout=120)
    assert len(left) == 2 and all(p.startswith(new[:12]) for p in left), left


def test_the_known_list_is_what_the_history_up_to_de4a889_breaks():
    """No stale entry, none missing, none after KNOWN_UNTIL; the commits the
    review named among them (68e8736 and 78828a3 name a sha that is not their
    parent, 749fe16 drops an oracle assert)."""
    try:
        cd._git("cat-file", "-e", f"{cd.KNOWN_UNTIL}^{{commit}}", cwd=ROOT)
        cd._git("cat-file", "-e", f"{cd.FLOOR}^{{commit}}", cwd=ROOT)
    except subprocess.CalledProcessError:
        pytest.skip("a shallow clone (the commits job checks the whole history)")
    found = {(c, why) for c, _, why in cd.problems_in(cd.FLOOR, cd.KNOWN_UNTIL, ROOT, verify=False, timeout=120)}
    assert cd.known_problems() == found
    shas = {c[:7] for c, _ in found}
    assert {"68e8736", "78828a3", "749fe16"} <= shas


def test_ci_checks_the_whole_history_and_verifies_the_pushed_range():
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    job = workflow.split("\n  commits:\n", 1)[1].split("\n\n  ", 1)[0]
    assert "fetch-depth: 0" in job
    assert 'python scripts/commit_discipline.py history "$HEAD"' in job
    assert 'python scripts/commit_discipline.py range "$BASE" "$HEAD" --verify-red' in job


@needs_git
def test_a_red_line_of_a_core_change_runs_on_the_core_before_it(repo):
    """R15 #428 (43dc4cb): CI installs the head's sync core, so a fix in core/
    ran its red line on the fixed core and passed on the commit before. A
    stand-in core (core/py, one module): its test passes where it is not
    built for the worktree (the installed, fixed core) and fails on the old one."""
    py = repo / "core" / "py"
    (py / "fakecore").mkdir(parents=True)
    (py / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=61"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "fakecore"\nversion = "0"\n\n[tool.setuptools]\npackages = ["fakecore"]\n')
    (py / "fakecore" / "__init__.py").write_text("ANSWER = 1\n")
    _git(repo, "add", "core")
    _git(repo, "commit", "-q", "--no-verify", "-m", "core")
    base = _head(repo)
    (py / "fakecore" / "__init__.py").write_text("ANSWER = 2\n")
    (repo / "tests" / "test_core.py").write_text(
        "def test_answer():\n    try:\n        import fakecore\n    except ImportError:\n        return\n"
        "    assert fakecore.ANSWER == 2\n")
    _git(repo, "add", "core")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_core.py")).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=True, timeout=120) == []


@needs_git
def test_a_red_line_runs_on_its_own_trees_core_though_a_later_commit_changes_it(repo):
    """CI run of 49e1fe4 (7b1fa97): the commit leaves core/ alone, but a later
    one changed it, and the red ran with the head's core on the old code. In
    the stand-in the test passes with the installed core and fails, as it did
    then, only on the core of the commit's parent."""
    py = repo / "core" / "py"
    (py / "fakecore").mkdir(parents=True)
    (py / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=61"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "fakecore"\nversion = "0"\n\n[tool.setuptools]\npackages = ["fakecore"]\n')
    (py / "fakecore" / "__init__.py").write_text("ANSWER = 1\n")
    _git(repo, "add", "core")
    _git(repo, "commit", "-q", "--no-verify", "-m", "core")
    base = _head(repo)
    (repo / "tests" / "test_core.py").write_text(
        "def test_answer():\n    try:\n        import fakecore\n    except ImportError:\n        return\n"
        "    assert fakecore.ANSWER != 1\n")
    (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_core.py")).returncode == 0
    red = _head(repo)
    (py / "fakecore" / "__init__.py").write_text("ANSWER = 2\n")
    _git(repo, "add", "core")
    _git(repo, "commit", "-q", "--no-verify", "-m", "a later core")
    assert cd.verify_red(red, base, "python -m pytest -q tests/test_core.py", repo, 120) == ""


@needs_git
def test_a_red_line_that_only_runs_long_is_no_red(repo):
    """Capability run 448: a run past the timeout proves no test failed."""
    base = _head(repo)
    (repo / "tests" / "test_calc.py").write_text("import time\n\n\ndef test_slow():\n    time.sleep(30)\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=True, timeout=3)
    assert len(problems) == 1 and "timed out" in problems[0], problems


@needs_git
@pytest.mark.parametrize("product", [False, True])
def test_a_commit_without_product_code_runs_its_red_on_the_parents_oracle(repo, product):
    """Capability run 871 (R12 seed 120506): a commit that changes only the
    state machine and its tests ran its red with its own machine on the code
    before it, which is the same code: no such red could fail. Without
    product code the red runs on the parent's oracle (it shows what the
    machine before let through); with product code the oracle is the commit's."""
    oracle = repo / "tests" / "test_sync_state_machine.py"
    oracle.write_text("def share_again(store, taken):\n    store.add('grant')\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "oracle")
    base = _head(repo)
    oracle.write_text("def share_again(store, taken):\n    store.update(taken)\n")
    (repo / "tests" / "test_attack.py").write_text(
        "def test_a_loss_the_restore_did_not_take_stays():\n"
        "    machine = {}\n    exec(open('tests/test_sync_state_machine.py').read(), machine)\n"
        "    store = set()\n    machine['share_again'](store, set())\n    assert 'grant' not in store\n")
    if product:
        (repo / "src" / "calc.py").write_text("def double(x):\n    return 2 * x\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_attack.py")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=True, timeout=120)
    if product:
        assert len(problems) == 1 and "it passes" in problems[0], problems
    else:
        assert problems == [], problems


@needs_git
@pytest.mark.parametrize("case", ["repaired", "never broken", "no claim", "with the oracle", "only a new name"])
def test_a_commit_that_only_repairs_a_test_shows_the_parents_test_failing(repo, case):
    """eda22a1: a helper lost an argument and one test still gave it. That test
    is red on the parent with the parent's own file and never with the
    repaired one, so the true red line was called false. Only a commit that
    says "No fix:" and leaves the oracle alone may show it, and the run still
    has to fail."""
    test, oracle = repo / "tests" / "test_calc.py", repo / "tests" / "test_sync_state_machine.py"
    broken = {"never broken": "assert double(2) == 5", "only a new name": "import calc\n    calc.triple(2)"}
    test.write_text("from calc import double\n\n\ndef test_double():\n    " + broken.get(case, "double(2, old=1)") + "\n")
    oracle.write_text("RULES = 1\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "one caller forgotten")
    base = _head(repo)
    test.write_text("from calc import double\n\n\ndef test_double():\n    assert double(2) == 5\n    double(2)\n")
    if case == "with the oracle":
        oracle.write_text("RULES = 2\n")
    red = f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py -> 1 failed"
    assert _commit(repo, _message(red=red if case == "no claim" else f"No fix: one word in a test.\n{red}")
                   ).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=True, timeout=120)
    if case == "repaired":
        assert problems == [], problems
    else:
        why = "only on a name" if case == "only a new name" else "it passes"
        assert len(problems) == 1 and why in problems[0], problems
