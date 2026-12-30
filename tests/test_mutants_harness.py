"""scripts/mutants.py (review e443cbc P2): a mutant is killed only by a failing test.

Capability run 448: a pytest run past the timeout counted as a kill, so a
mutant whose tests were merely slow was reported caught.
"""

from __future__ import annotations

import os

from scripts import mutants as mutants_module
from scripts.mutants import MUTANTS, ROOT, Mutant, check


def _mutant(tmp_path, test_body: str) -> Mutant:
    (tmp_path / "mutee.py").write_text("LIMIT = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_mutee.py").write_text(test_body, encoding="utf-8")
    return Mutant("T1", "open", "mutee.py", "LIMIT = 1\n", "LIMIT = 2\n", ("tests/test_mutee.py",), "probe")


def test_a_failing_test_kills_the_mutant(tmp_path):
    mutant = _mutant(tmp_path, "from mutee import LIMIT\n\n\ndef test_limit():\n    assert LIMIT == 1\n")
    assert check(tmp_path, mutant, timeout=120) == ""
    assert (tmp_path / "mutee.py").read_text(encoding="utf-8") == "LIMIT = 1\n"


def test_a_crlf_checkout_gets_back_its_bytes(tmp_path):
    """A Windows checkout (CRLF) matched the mutant only after newline
    translation and got its files back with other line endings."""
    mutant = _mutant(tmp_path, "from mutee import LIMIT\n\n\ndef test_limit():\n    assert LIMIT == 1\n")
    (tmp_path / "mutee.py").write_bytes(b"# probe\r\nLIMIT = 1\r\n")
    assert check(tmp_path, mutant, timeout=120) == ""
    assert (tmp_path / "mutee.py").read_bytes() == b"# probe\r\nLIMIT = 1\r\n"


def test_a_slow_run_is_no_kill(tmp_path):
    mutant = _mutant(tmp_path, "import time\n\n\ndef test_slow():\n    time.sleep(30)\n")
    why = check(tmp_path, mutant, timeout=3)
    assert "timed out" in why and "not proven killed" in why
    assert (tmp_path / "mutee.py").read_text(encoding="utf-8") == "LIMIT = 1\n"


def test_passing_tests_are_a_survivor(tmp_path):
    mutant = _mutant(tmp_path, "def test_nothing():\n    pass\n")
    assert check(tmp_path, mutant, timeout=120).startswith("survived")


def test_every_mutant_still_fits_the_code():
    """The weekly run found mutants of moved code only then (R9 after R17,
    R8/B1-B3 after the team log moved into the core, docs/CORE_UNIFICATION.md)."""
    for mutant in MUTANTS:
        text = (ROOT / mutant.path).read_text(encoding="utf-8")
        assert text.count(mutant.old) == 1, f"{mutant.name}: {mutant.path} no longer holds its code once"
        for test in mutant.tests:
            if mutant.path.startswith("core/"):
                assert (ROOT / "core" / "tests" / f"{test}.rs").is_file(), f"{mutant.name}: {test}"
            else:
                assert (ROOT / test.split("::")[0]).is_file(), f"{mutant.name}: {test}"
        for test in mutant.py + mutant.web:
            assert (ROOT / test.split("::")[0]).is_file(), f"{mutant.name}: {test}"


def test_every_core_mutant_dies_on_the_python_and_web_vectors_too():
    """Review 11 R11-P2-4: a core mutant killed only by cargo test proves
    nothing about the bindings the clients call; each one is built into the
    Python binding and the web module and their vector tests must fail too."""
    core = [m for m in MUTANTS if m.path.startswith("core/")]
    assert len(core) >= 17
    for mutant in core:
        # The server's restore rules (core/src/server.rs) run on the server alone.
        assert mutant.py and (mutant.web or mutant.path == "core/src/server.rs"), mutant.name
    assert not [m.name for m in MUTANTS if not m.path.startswith("core/") and (m.py or m.web)]


def test_the_push_subset_has_what_review_11_asked_for():
    """Review 11 R11-P2-4: O12w, N1d, N1w, N7b, rb1 and MAX_DEPTH are
    mutants here, and they run in the python job on every push."""
    names = {m.name for m in MUTANTS}
    push = getattr(mutants_module, "PUSH", ())
    assert {"O12w", "N1", "N1d", "N1w", "N7b", "RB1", "D1"} <= set(push) <= names
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    job = workflow.split("\n  python-half:\n", 1)[-1].split("\n\n  ", 1)[0]
    assert job.index("python scripts/mutants.py --here --push") > job.index("python -m pytest -q")


def test_a_mutant_test_needing_qt_has_qt_in_the_job_that_runs_it():
    """Dispatch run 47546441710: KS5's test skips without PySide6, the
    mutants job did not install it and KS5 read as survived."""
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    jobs = {name: workflow.split(f"\n  {name}:\n", 1)[-1].split("\n\n  ", 1)[0] for name in ("mutants", "mutants-pr")}
    pr = set(getattr(mutants_module, "PR", ()))
    for mutant in MUTANTS:
        files = {t.split("::")[0] for t in mutant.tests + mutant.py if t.startswith("tests/")}
        if not any('importorskip("PySide6")' in (ROOT / f).read_text(encoding="utf-8") for f in files):
            continue
        for name in ("mutants",) + (("mutants-pr",) if mutant.name in pr else ()):
            job = jobs[name]
            assert "--extra gui" in job and "QT_QPA_PLATFORM: offscreen" in job and "libegl1" in job, (mutant.name, name)


def test_a_mutant_test_needing_keepass_has_it_in_the_job_that_runs_it():
    """As above, for the library that reads a KeePass file (IMP113)."""
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    needs = {m.name for m in MUTANTS for t in m.tests if t.startswith("tests/")
             and 'importorskip("pykeepass")' in (ROOT / t.split("::")[0]).read_text(encoding="utf-8")}
    for name, played in (("mutants", needs), ("mutants-pr", needs & set(getattr(mutants_module, "PR", ())))):
        job = workflow.split(f"\n  {name}:\n", 1)[-1].split("\n\n  ", 1)[0]
        assert not played or "--extra import" in job, (name, played)


def test_the_pull_request_subset_has_what_review_10_asked_for():
    """Review 10 section 7 point 5: O2, the vouchers' binding, the web's
    identity from the verify reply, the core's tombstone and the personal
    tree's rules are mutants here, and these run on every pull request."""
    names = {m.name: m for m in MUTANTS}
    pr = getattr(mutants_module, "PR", ())
    assert {"O2", "R13", "R14", "W1", "T1", "P1", "P2"} <= set(pr) <= set(names)
    assert "tests/test_r17_proc_o2_readd_without_material.py" in names["O2"].tests
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    job = workflow.split("\n  mutants-pr:\n", 1)[-1].split("\n\n  ", 1)[0]
    assert "if: github.event_name == 'pull_request'" in job
    assert "python scripts/mutants.py --here --pr" in job


def test_a_mutant_is_never_judged_by_the_code_of_the_one_before_it(tmp_path):
    """Two mutants of one file, of the same length and written in the same second."""
    (tmp_path / "src").mkdir()
    code, check = tmp_path / "src" / "judged_module.py", tmp_path / "check_it.py"
    check.write_text("import judged_module\n\n\ndef test_it():\n    assert judged_module.VALUE == 1\n")
    codes = []
    for value in (1, 2):
        code.write_text(f"VALUE = {value}\n")
        os.utime(code, (1_700_000_000, 1_700_000_000))
        codes.append(mutants_module._run_tests(tmp_path, ["check_it.py"], False).returncode)
    assert codes == [0, 1]
