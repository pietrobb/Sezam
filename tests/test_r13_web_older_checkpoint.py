"""Review 13 (06c2adf) item 2, the web: a sync checkpoint from an older Sezam
ended every sign-in with "Clear the site data and sign in again", which drops
this browser's queue of unsent changes. It now leads to the takeover the pull
offers after a server restore: confirmed with the password, the server's
state is taken and the unsent changes are downloaded to a file first."""

from __future__ import annotations

import re
from pathlib import Path

from tests.test_review_web import APP, _function, _run, pytestmark  # noqa: F401

I18N = (Path(__file__).parents[1] / "web" / "static" / "js" / "i18n.js").read_text(encoding="utf-8")


def test_an_older_checkpoint_is_named_and_never_asks_to_clear_the_site_data():
    result = _run(["checkPulledStateAgainstCheckpoint"], """
    (() => { try { checkPulledStateAgainstCheckpoint({ last_sync_seq: 5 }, {}); return 'ok'; }
             catch (err) { return err.message; } })()
    """)
    assert result.startswith("OLDER CHECKPOINT"), result
    assert "site data" not in result


def test_the_pull_offers_the_takeover_for_an_older_checkpoint():
    pull = _function("pullAndBuildTreeLocked")
    gate = re.search(r"if \(!/\^\(([^)]*)\)/\.test\(err\.message", pull)
    assert gate and "OLDER CHECKPOINT" in gate.group(1).split("|"), gate
    assert "'sync.older_checkpoint_confirm'" in pull
    # No second pull first: an older checkpoint stays older.
    assert "!stateRechecked && !older" in pull


def test_the_takeover_text_warns_against_clearing_the_site_data_in_both_languages():
    texts = re.findall(r"'sync\.older_checkpoint_confirm': '((?:[^'\\]|\\.)*)'", I18N)
    assert len(texts) == 2
    assert "Nemažte dáta stránky" in texts[0]
    assert "Do not clear the site data" in texts[1]
    assert "Clear the site data and sign in again" not in APP
