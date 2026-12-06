"""Review 12 of d70aba5 (core, low): three lockfiles, no check that they agree.

The core is built three times: core/Cargo.lock (the core and the web's wasm),
core/py/Cargo.lock (desktop and server) and core/ffi/Cargo.lock (phone).
Each lock pins its own crates, so a `cargo update` in one directory moved
serde or unicode-normalization for one client only, and the clients ran the
"same" rules on different JSON parsing or NFC tables. Every crate two locks
share must have the same versions in both, and each lock must name the core
at the version core/Cargo.toml has.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ("core/Cargo.lock", "core/py/Cargo.lock", "core/ffi/Cargo.lock")


def _versions(text: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for package in tomllib.loads(text)["package"]:
        out.setdefault(package["name"], set()).add(package["version"])
    return out


def _core_closure(text: str) -> dict[str, set[str]]:
    """The crates the core itself builds against, by name: its dependencies
    and theirs (a binding's own crates, wasm-bindgen or pyo3, are not the
    core's and may differ)."""
    packages = tomllib.loads(text)["package"]
    by_name: dict[str, list[dict]] = {}
    for p in packages:
        by_name.setdefault(p["name"], []).append(p)

    def find(dep: str) -> dict:
        name, *rest = dep.split(" ")
        (hit,) = [p for p in by_name[name] if not rest or p["version"] == rest[0]]
        return hit

    out: dict[str, set[str]] = {}
    todo = list(by_name.get("sezam-sync-core", []))
    while todo:
        p = todo.pop()
        if p["version"] in out.get(p["name"], set()):
            continue
        out.setdefault(p["name"], set()).add(p["version"])
        todo += [find(d) for d in p.get("dependencies", [])]
    return out


def disagreements(locks: dict[str, str], core_version: str) -> list[str]:
    parsed = {name: _core_closure(text) for name, text in locks.items()}
    out = []
    for name, crates in parsed.items():
        if crates.get("sezam-sync-core") != {core_version}:
            out.append(f"{name}: sezam-sync-core {sorted(crates.get('sezam-sync-core', ()))}, core is {core_version}")
    names = sorted({crate for crates in parsed.values() for crate in crates})
    for crate in names:
        seen = {lock: crates.get(crate, set()) for lock, crates in parsed.items()}
        if len({frozenset(v) for v in seen.values()}) > 1:
            out.append(f"{crate}: " + ", ".join(f"{lock} {sorted(v)}" for lock, v in seen.items()))
    return out


def _real() -> tuple[dict[str, str], str]:
    core = tomllib.loads((ROOT / "core" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    return {lock: (ROOT / lock).read_text(encoding="utf-8") for lock in LOCKS}, core


def test_the_three_locks_pin_the_same_crates():
    locks, core = _real()
    assert disagreements(locks, core) == []
    closure = _core_closure(locks["core/Cargo.lock"])
    assert {"serde", "serde_json", "unicode-normalization", "sha2", "sezam-sync-core"} <= set(closure)


def test_a_crate_moved_in_one_lock_is_caught():
    locks, core = _real()
    serde = sorted(_versions(locks["core/py/Cargo.lock"])["serde_json"])[0]
    moved = dict(locks)
    moved["core/py/Cargo.lock"] = locks["core/py/Cargo.lock"].replace(
        f'name = "serde_json"\nversion = "{serde}"', 'name = "serde_json"\nversion = "1.0.0"')
    assert moved != locks
    assert any(d.startswith("serde_json: ") for d in disagreements(moved, core))


def test_a_lock_of_an_older_core_is_caught():
    locks, core = _real()
    assert any("core/ffi/Cargo.lock: sezam-sync-core" in d for d in disagreements(locks, "9.9.9"))
