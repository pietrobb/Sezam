"""Review 2052248 #1 on the web client (R-C4): a running page session notices
a rotation made elsewhere.

The page's own change of the password, one request the other devices follow:
tests/test_page_password_change.py (step 3.1 of docs/ROOT_CAUSE_PLAN.md).
"""

from __future__ import annotations

import base64
import json
import subprocess

from tests.node_support import node_cmd, requires_node
from tests.test_review_web import SYNC_CORE_JS, _function, _with_helpers

pytestmark = requires_node

SESSION_HARNESS = r"""
const vm = require('vm');
const input = JSON.parse(Buffer.from(process.argv[1], 'base64').toString('utf8'));
const context = { console, Promise, Number, JSON, Error, TextEncoder, TextDecoder, atob };
context.globalThis = context;
vm.createContext(context);
// The page loads the shared sync core before app.js.
vm.runInContext(require('fs').readFileSync(process.argv[2], 'utf8'), context);
vm.runInContext(require('fs').readFileSync(0, 'utf8'), context);
context.state = input.state;
context.ensureSodium = async () => ({});
context.apiFetch = async () => ({ objects: [], key_epoch: input.serverEpoch, max_commit_seq: 3, head_commit_seq: 0 });
context.t = key => key;
context.endSessionForKeyEpochChange = () => { context.ended = true; };
(async () => {
  let error = null;
  try { await context.pullAndBuildTreeLocked(); } catch (err) { error = err.message; }
  console.log(JSON.stringify({ error, ended: !!context.ended }));
})();
"""


def _pull(state: dict, server_epoch: int) -> dict:
    payload = json.dumps({"state": state, "serverEpoch": server_epoch})
    out = subprocess.run(
        [
            node_cmd(), "-e", SESSION_HARNESS,
            base64.b64encode(payload.encode()).decode(),
            str(SYNC_CORE_JS),
        ],
        input=_with_helpers(_function("pullAndBuildTreeLocked") + _function("saveWebServerTakeover")),
        encoding="utf-8",
        capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_running_web_session_ends_when_the_key_epoch_moves_elsewhere():
    base = {"syncCheckpointLoaded": True, "outboxLoaded": True, "lastCommitSeq": 3}
    running = _pull({**base, "syncObjects": {}, "keyEpoch": 1}, server_epoch=2)
    assert running == {"error": "error.key_epoch_changed", "ended": True}

    # The first pull of a login takes the epoch of the KEK it just derived.
    login = _pull({**base, "syncObjects": None, "keyEpoch": 0}, server_epoch=2)
    assert not login["ended"] and login["error"] != "error.key_epoch_changed"
