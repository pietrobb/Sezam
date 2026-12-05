"""Review 11 R11-P1-6, phone: what the core refuses is an Exception.

syncCore threw StateError, an Error: `on Exception` in _syncOnce let it
through, so a refusal in the pull before the push held the personal tree's
rows back. It throws SyncCoreRefusal (an Exception) now, encodes its input
before allocating (opPtr leaked when jsonEncode threw), and the app checks
the bundled core's version at start, as the desktop does
(mobile/test/r11_phone_core_errors_test.dart).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from tests.test_cross_client_password_change import _phone

ROOT = Path(__file__).resolve().parents[1]
PHONE_TEST = "test/r11_phone_core_errors_test.dart"


def test_the_phone_needs_the_core_it_is_built_with():
    cargo = tomllib.loads((ROOT / "core" / "Cargo.toml").read_text(encoding="utf-8"))
    source = (ROOT / "mobile" / "lib" / "services" / "sync_core.dart").read_text(encoding="utf-8")
    pinned = re.search(r"^const syncCoreVersion = '([^']+)';", source, re.M)
    assert pinned and pinned.group(1) == cargo["package"]["version"]
    main = (ROOT / "mobile" / "lib" / "main.dart").read_text(encoding="utf-8")
    assert main.index("checkSyncCoreVersion();") < main.index("CryptoService().init()")


def test_the_phone_core_refuses_with_an_exception(tmp_path):
    out = _phone("http://127.0.0.1:9", tmp_path, {}, {}, PHONE_TEST)
    assert "All tests passed!" in out, out
