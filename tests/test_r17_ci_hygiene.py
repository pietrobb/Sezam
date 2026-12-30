"""Review 10 (c02cc47) section 5: CI and public repository hygiene.

What a pushed commit runs and what compose deploys must be what was
reviewed, byte for byte:

* every action is pinned to a commit SHA (a tag can be moved), including the
  third-party subosito/flutter-action;
* no installer is piped into a shell (Rust came from 'curl | sh');
* Python packages come from uv.lock with their hashes, the phone's from
  pubspec.lock (--enforce-lockfile);
* cargo-audit and pip-audit run;
* the MariaDB image is pinned by digest, the same in CI and compose, and
  Dependabot watches compose.yaml;
* compose passes SEZAM_BOOTSTRAP_DISABLED on to the server;
* the web page loads no fonts from Google;
* the README says the server serves the web client's JavaScript.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
TESTS = ROOT / ".github" / "workflows" / "tests.yml"


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _runs(path: Path) -> list[str]:
    """Every shell command of a workflow, one-line and block ``run:`` alike."""
    out, block, indent = [], None, 0
    for line in _lines(path):
        stripped = line.strip()
        if block is not None:
            if stripped and len(line) - len(line.lstrip()) <= indent:
                out.extend(block)
                block = None
            else:
                block.append(stripped)
                continue
        match = re.match(r"^(\s*)(?:- )?run: ?(.*)$", line)
        if match:
            if match.group(2) in ("|", ">-", ">"):
                block, indent = [], len(match.group(1))
            else:
                out.append(match.group(2))
    if block:
        out.extend(block)
    return out


def test_every_action_is_pinned_to_a_commit():
    for path in WORKFLOWS:
        for line in _lines(path):
            match = re.match(r"^\s*(?:- )?uses:\s*(\S+)", line)
            if match:
                assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", match.group(1)), (
                    f"{path.name}: {match.group(1)} is not pinned to a commit"
                )


def test_no_installer_is_piped_into_a_shell():
    for path in WORKFLOWS:
        for run in _runs(path):
            assert not re.search(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", run), f"{path.name}: {run}"


def test_rustup_is_checked_against_its_hash():
    runs = " ".join(_runs(TESTS))
    if "rustup-init" in runs:
        assert re.search(r"[0-9a-f]{64}\s+\*?\.?/?rustup-init\" \| sha256sum -c", runs)


def test_python_packages_come_from_the_lock_with_hashes():
    for path in WORKFLOWS:
        for run in _runs(path):
            if "pip install" not in run:
                continue
            if "--require-hashes" in run:
                assert "-r " in run, run
                continue
            # Only this repository's own packages, without their dependencies,
            # and with the build tools the locked install put there: build
            # isolation would fetch maturin and setuptools unhashed (run 728).
            assert "--no-deps" in run, f"{path.name}: {run}"
            assert "--no-build-isolation" in run, f"{path.name}: {run}"
            targets = [t for t in run.split("pip install", 1)[1].split() if not t.startswith("-")]
            assert targets and all(t in ("./core/py", ".") for t in targets), run
    exports = [r for r in _runs(TESTS) if r.startswith("uv export")]
    assert exports and all("--locked" in r and "--group build" in r for r in exports)


def test_the_build_tools_are_the_locked_ones():
    """What [build-system] asks for is exactly what the build group locks."""
    import tomllib

    group = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["dependency-groups"]["build"]
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    for project in (ROOT / "pyproject.toml", ROOT / "core" / "py" / "pyproject.toml"):
        for req in tomllib.loads(project.read_text(encoding="utf-8"))["build-system"]["requires"]:
            assert re.fullmatch(r"[\w.-]+==[\w.]+", req) and req in group, f"{project}: {req}"
            name, version = req.split("==")
            assert f'name = "{name}"\nversion = "{version}"' in lock, req


def test_the_phone_packages_come_from_its_lock():
    gets = [r for path in WORKFLOWS for r in _runs(path) if "pub get" in r]
    assert gets and all("--enforce-lockfile" in r for r in gets)


def test_dependencies_are_audited():
    runs = _runs(TESTS)
    for lock in ("Cargo.lock", "py/Cargo.lock", "ffi/Cargo.lock"):
        assert (ROOT / "core" / lock).exists()
        assert any(r.startswith("cargo audit") and f"--file {lock}" in r for r in runs), lock
    assert any("pip_audit" in r and "--require-hashes" in r for r in runs)


def _job(name: str) -> str:
    return TESTS.read_text(encoding="utf-8").split(f"\n  {name}:\n", 1)[-1].split("\n\n  ", 1)[0]


def test_the_two_halves_of_the_python_suite_are_the_whole_suite():
    """One half runs what a pattern names, the other all it does not name, so
    no test file can fall between them; each half runs on every push."""
    job = _job("python-half")
    assert "if: github.event_name != 'schedule'\n" in job and "continue-on-error" not in job
    assert "        half: [r13, rest]\n" in job
    suites = re.findall(r"- if: matrix\.half == '(\w+)'\n\s+run: python -m pytest -q (.+)\n", job)
    assert len(suites) == job.count("python -m pytest") == 2
    named = dict(suites)
    assert named["rest"] == f"--ignore-glob='{named['r13']}'"
    assert list(ROOT.glob(named["r13"]))


def test_the_check_main_requires_is_green_only_when_both_halves_are():
    """The branch rule asks for "python". A job that is skipped counts as
    passed there, so this one always runs and says so when a half did not."""
    job = _job("python")
    assert "if: always() && github.event_name != 'schedule'\n" in job
    assert "needs: [python-half, rules]\n" in job
    assert job.rstrip().endswith(
        '- run: test "${{ needs.python-half.result }}" = success\n'
        '      - run: test "${{ needs.rules.result }}" = success'
    )


def test_the_rules_and_the_replay_run_on_every_push_and_the_whole_model_at_night():
    """tests/model/replay.py is not named test_*, so that the halves do not
    grow: only this job runs it, and without the job nobody would notice."""
    job = _job("rules")
    assert "if: github.event_name != 'schedule'\n" in job and "continue-on-error" not in job
    assert "      - run: python tests/model/search.py small\n" in job
    assert job.rstrip().endswith("- run: python -m pytest -q tests/model/replay.py")
    whole = _job("rules-whole")
    assert "if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'\n" in whole
    assert "continue-on-error" not in whole and "      - run: python tests/model/search.py all" in whole


def _image(text: str) -> str:
    return re.search(r"image:\s*(mariadb:\S+)", text).group(1)


def test_mariadb_is_pinned_by_digest_and_watched():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    assert re.fullmatch(r"mariadb:[\w.]+@sha256:[0-9a-f]{64}", _image(compose))
    assert _image(TESTS.read_text(encoding="utf-8")) == _image(compose)
    dependabot = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert '- package-ecosystem: "docker-compose"' in dependabot


def test_compose_passes_the_bootstrap_switch_on():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    api = compose[compose.index("\n  sezam-api:\n"):]
    assert re.search(r"\n      SEZAM_BOOTSTRAP_DISABLED: \$\{SEZAM_BOOTSTRAP_DISABLED:-\S*\}\n", api)


def test_the_page_loads_no_font_from_google():
    for path in [ROOT / "server" / "app" / "main.py", *(ROOT / "web").rglob("*.html"),
                 *(ROOT / "web").rglob("*.css")]:
        text = path.read_text(encoding="utf-8")
        assert "fonts.googleapis.com" not in text and "fonts.gstatic.com" not in text, path


def test_the_readme_says_who_serves_the_web_client():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "web/static/js" in readme and "the sync server serves" in readme
