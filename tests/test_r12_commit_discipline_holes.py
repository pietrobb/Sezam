"""Review 12 of d70aba5, process: three holes in scripts/commit_discipline.py
(four real commits went through them) and recommendation 2.

1. A red test that fails on the parent only on ``hasattr`` (or a getattr
   with a default, or an instance attribute) shows a new name, not wrong code.
2. An assert removed from a module the state machine imports (its oracle
   helpers) loosens the oracle as much as one removed from the file itself.
3. A ``No fix:`` commit that changes product code is a fix without a red.
4. A commit that narrows the oracle carries its own attacking test: a red
   line on a test outside the oracle.
"""
from __future__ import annotations

import pytest

from tests.test_commit_discipline import _commit, _git, _head, _message, cd, needs_git, repo  # noqa: F401


@needs_git
@pytest.mark.parametrize("probe", [
    "import calc\n\n\ndef test_has():\n    assert hasattr(calc, 'triple')\n",
    "import calc\n\n\ndef test_get():\n    assert callable(getattr(calc, 'triple', None))\n",
    "import calc\n\n\ndef test_obj():\n    assert calc.Box().triple(2) == 6\n",
])
def test_a_red_only_on_hasattr_is_no_red(repo, probe):  # noqa: F811
    base = _head(repo)
    (repo / "src" / "calc.py").write_text(
        "def double(x):\n    return 2 * x\n\n\ndef triple(x):\n    return 3 * x\n\n\n"
        "class Box:\n    def triple(self, x):\n        return 3 * x\n")
    if "Box" in probe:
        _git(repo, "add", "src")
        _git(repo, "commit", "-q", "--no-verify", "-m", "a box without triple")
        (repo / "src" / "calc.py").write_text("class Box:\n    pass\n")
        _git(repo, "add", "src")
        _git(repo, "commit", "-q", "--no-verify", "-m", "the box loses it")
        base = _head(repo)
        (repo / "src" / "calc.py").write_text("class Box:\n    def triple(self, x):\n        return 3 * x\n")
    (repo / "tests" / "test_calc.py").write_text(probe)
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=True, timeout=120)
    assert len(problems) == 1 and "only on a name" in problems[0], problems


@needs_git
def test_a_wrong_value_next_to_a_hasattr_is_still_red(repo):  # noqa: F811
    (repo / "src" / "calc.py").write_text("def triple(x):\n    return x\n")
    _git(repo, "add", "src")
    _git(repo, "commit", "-q", "--no-verify", "-m", "a wrong triple")
    base = _head(repo)
    (repo / "src" / "calc.py").write_text("def triple(x):\n    return 3 * x\n")
    (repo / "tests" / "test_calc.py").write_text(
        "import calc\n\n\ndef test_has():\n    assert hasattr(calc, 'triple')\n    assert calc.triple(2) == 6\n")
    assert _commit(repo, _message(red=f"Red on {base[:9]}: python -m pytest -q tests/test_calc.py")).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=True, timeout=120) == []


@needs_git
def test_an_assert_removed_from_an_oracle_helper_loosens_the_oracle(repo):  # noqa: F811
    (repo / "tests" / "__init__.py").write_text("")
    (repo / "tests" / "test_sync_state_machine.py").write_text(
        "from tests import server_lies as lies\nfrom tests.oracle_rules import judge\n\n\n"
        "def test_machine():\n    judge(lies.ONE)\n")
    (repo / "tests" / "server_lies.py").write_text("ONE = 1\n")
    (repo / "tests" / "oracle_rules.py").write_text("def judge(x):\n    assert x > 0\n    assert x < 9\n")
    (repo / "tests" / "test_other.py").write_text("def test_o():\n    assert 1 < 9\n")
    _git(repo, "add", "tests")
    _git(repo, "commit", "-q", "--no-verify", "-m", "oracle and its helpers")
    base = _head(repo)
    (repo / "tests" / "oracle_rules.py").write_text("def judge(x):\n    assert x > 0\n")
    assert _commit(repo, _message(red="No fix: a helper")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "Oracle narrowed: INV-" in problems[0], problems

    # Another test file is no oracle: its asserts go with the test.
    _git(repo, "reset", "-q", "--hard", base)
    (repo / "tests" / "test_other.py").write_text("def test_o():\n    pass\n")
    assert _commit(repo, _message(red="No fix: an old test")).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=False, timeout=120) == []


@needs_git
@pytest.mark.parametrize("path", ["src/calc.py", "server/app.py", "web/static/app.js", "mobile/lib/x.dart",
                                  "core/src/lib.rs"])
def test_no_fix_that_changes_product_code_is_refused(repo, path):  # noqa: F811
    base = _head(repo)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed = True\n")
    _git(repo, "add", path.split("/")[0])
    # The hook refuses it already.
    done = _commit(repo, _message(red="No fix: tidying"))
    assert done.returncode != 0 and "No fix" in done.stderr, done.stderr
    # CI refuses one that went past the hook.
    _git(repo, "commit", "-q", "--no-verify", "-m", _message(red="No fix: tidying"))
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and f"'No fix:' but changes product code ({path})" in problems[0], problems


@needs_git
def test_no_fix_for_tests_docs_and_tooling_passes(repo):  # noqa: F811
    base = _head(repo)
    for path in ("docs/x.md", "scripts/x.py", "tests/test_x.py", "mobile/test/x_test.dart", ".github/x.yml"):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text("x = 1\n")
    _git(repo, "add", "docs", "scripts", "tests", "mobile", ".github")
    assert _commit(repo, _message(red="No fix: docs, tooling, tests")).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=False, timeout=120) == []


@needs_git
def test_a_narrowed_oracle_carries_its_own_attacking_test(repo):  # noqa: F811
    """Recommendation 2: the narrowing leans on a claim (the code really does
    X); a test outside the oracle attacks that claim and fails on the parent."""
    oracle = repo / "tests" / "test_sync_state_machine.py"
    oracle.write_text("def check(x):\n    assert x > 0\n    assert x < 9\n")
    (repo / "scripts" / "mutants.py").write_text('MUTANTS = (Mutant(\n    "O99", "open", "src/x.py",),)\n')
    _git(repo, "add", "tests", "scripts")
    _git(repo, "commit", "-q", "--no-verify", "-m", "oracle")
    base = _head(repo)
    note = "Oracle narrowed: INV-6 a write after a re-key may wait\nMutant: O99\n"
    oracle.write_text("def check(x):\n    assert x > 0\n")
    assert _commit(repo, _message(red=note + "No fix: the oracle only")).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "attacking test" in problems[0], problems

    _git(repo, "reset", "-q", "--soft", base)
    red = f"Red on {base[:9]}: python -m pytest -q tests/test_sync_state_machine.py"
    assert _commit(repo, _message(red=note + red)).returncode == 0
    problems = cd.check_range(base, _head(repo), repo, verify=False, timeout=120)
    assert len(problems) == 1 and "attacking test" in problems[0], problems

    _git(repo, "reset", "-q", "--soft", base)
    (repo / "tests" / "test_waits.py").write_text("def test_waits():\n    assert False\n")
    red = f"Red on {base[:9]}: python -m pytest -q tests/test_waits.py"
    assert _commit(repo, _message(red=note + red)).returncode == 0
    assert cd.check_range(base, _head(repo), repo, verify=False, timeout=120) == []
