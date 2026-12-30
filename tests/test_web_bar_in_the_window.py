"""The bars about unsent changes, set-aside work and the team are inside the window.

Package 3.2: a change stays unsent until a pull brings it back, and the bar is
the one place on the page that says so, asks about a colleague's text and has
the ways out. The page put it below a screen as high as the window, in a body
that does not scroll, and app.css had no rule for it: nobody ever saw it.
Measured in Chromium at 1280 x 900: it began at 900. The bar and the screen
now share the window's height. A lock takes the bars away with the session.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.test_review_web import APP, _function, pytestmark  # noqa: F401

CSS = (Path(__file__).resolve().parent.parent / "web/static/css/app.css").read_text(encoding="utf-8")


def _rule(selector: str) -> dict[str, str]:
    """The declarations of the one rule for `selector`; {}: there is none."""
    rules = re.findall(rf"^{re.escape(selector)} \{{([^}}]*)\}}", CSS, re.M)
    assert len(rules) < 2, selector
    return dict(re.findall(r"([\w-]+):\s*([^;]+);", "".join(rules)))


def test_a_bar_takes_its_height_from_the_screen_not_from_below_the_window():
    assert _rule(".screen").get("height") == "100%"  # of what the bars leave, not the window's
    assert _rule("#app, #share-screen") == {"flex": "1 1 0", "min-height": "0"}
    body, bar = _rule("body"), _rule(".sync-conflict-banner")
    assert body.items() >= {"height": "100vh", "overflow": "hidden", "display": "flex",
                            "flex-direction": "column"}.items(), body
    # Long texts scroll inside the bar, so its buttons can be reached.
    assert bar.items() >= {"flex": "none", "overflow-y": "auto", "max-height": "30vh"}.items(), bar


def test_every_bar_is_one_of_these_and_goes_with_the_session():
    bars = re.findall(r"(\w+)\.className = '([\w-]*banner)';", APP)
    assert len(bars) == 5 and {name for _bar, name in bars} == {"sync-conflict-banner"}, bars
    assert "document.querySelectorAll('.sync-conflict-banner').forEach(bar => bar.remove());" in _function(
        "clearSensitiveDom")
