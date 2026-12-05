"""Review 11 R11-P2-6: the page reads the team log head from the reply's text.

JSON.parse reads ``"seq": 2.0`` as 2. The desktop and the phone refuse that
head (malformed_head: tests/vectors/team_log_mismatch.json
``*/malformed_head/seq_whole_float``); the page followed it. The core reads
the head from the reply's text (team_log_head_in_reply)."""
from __future__ import annotations

import json

import pytest

from tests.node_support import node_problem
from tests.team_log_mismatch_vectors import VECTORS_PATH
from tests.test_review_web import APP, _function, _run_source
from tests.test_team_log_web_rekey import FUNCTIONS, TEAMLOG_JS

CASES = {c["name"]: c for c in json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["cases"]}
NAMES = (*FUNCTIONS, "webTeamLogRefusal", "parseReply", "replyTeamLogHead")


def _api_fetch() -> str:
    """apiFetch to its closing line (its `options = {}` ends _function early)."""
    start = APP.index("async function apiFetch(")
    return APP[start:APP.index("\n}\n", start) + 3]

SCRIPT = """(async () => {
  const REPLY = %s;
  globalThis.fetchWithTimeout = async () => ({
    ok: true, status: 200, text: async () => REPLY, json: async () => JSON.parse(REPLY),
  });
  webLocalTeamLogRefusal = () => null;
  state.teamLog = null;
  state.syncCheckpoint = null;
  const refusal = await webTeamLogRefusal(sodium);
  return { cause: refusal ? refusal.teamLogCause ?? null : null };
})()"""


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for app.js")
@pytest.mark.parametrize("name", ["fresh/malformed_head/seq_whole_float", "fresh/malformed_head/seq_fraction"])
def test_a_head_the_other_clients_refuse_is_refused_on_the_page(name):
    case = CASES[name]
    reply = json.dumps({"head": case["server"]["head"], "records": case["server"]["records"]})
    assert '"seq": ' + json.dumps(case["server"]["head"]["seq"]) in reply
    # The page's functions this path reaches (the reply reader where the page has it).
    helpers = TEAMLOG_JS + ("\nvar API_BASE = '', ENVELOPE_ALG = 1, SCHEMA_VERSION = 1, TEAM_LOG_PAGES = 1000, "
                            "BLOB_KIND = { NODE_META: 1 };\nvar webLocalTeamLogRefusal;\n")
    helpers += _api_fetch() + "\n".join(_function(n) for n in dict.fromkeys(NAMES) if f"function {n}(" in APP)
    assert _run_source(helpers, SCRIPT % json.dumps(reply)) == {"cause": "malformed_head"}
