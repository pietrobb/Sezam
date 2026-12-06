"""PR #31: CI's core job refused unformatted Rust (cargo fmt --check) that the
local suite never saw, since only cargo reads core/. The same check here."""

import shutil
import subprocess
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parent.parent / "core"
CRATES = ["Cargo.toml", "py/Cargo.toml", "wasm/Cargo.toml", "ffi/Cargo.toml"]


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo is not installed")
@pytest.mark.parametrize("manifest", CRATES)
def test_the_core_crates_are_formatted(manifest):
    out = subprocess.run(
        ["cargo", "fmt", "--check", "--manifest-path", str(CORE / manifest)],
        capture_output=True, text=True, timeout=120,
    )
    assert out.returncode == 0, out.stdout + out.stderr
