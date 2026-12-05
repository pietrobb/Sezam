"""Review 11 part 5.6 (R11-P2-6i, W6): the Argon2 worker is versioned by
its content like every other asset of the page.

app.js started it as new Worker('/static/js/argon2-worker.js'): one URL for
every release, so a browser holding the old worker in its cache kept running
it next to a new app.js (the c78fd19 bug the ?v= versions were made to end).
The page now names the worker, the server versions that reference, and the
page starts the worker from it."""

from __future__ import annotations

import hashlib

from server.app import main
from tests.test_review_web import _run, pytestmark  # noqa: F401

WORKER = "/static/js/argon2-worker.js"


def test_the_page_names_the_worker_under_its_content_version():
    digest = hashlib.sha256((main._WEB_ROOT / WORKER.lstrip("/")).read_bytes()).hexdigest()[:16]
    assert f'href="{WORKER}?v={digest}"' in main._web_shell("index.html")


def test_the_worker_is_started_from_the_url_the_page_names():
    script = """
      const started = [];
      Worker = function (url) { started.push(url); this.postMessage = () => {}; this.terminate = () => {}; };
      setTimeout = () => 0;
      const named = { getAttribute: name => name === 'href' ? '/static/js/argon2-worker.js?v=0123456789abcdef' : null };
      document.getElementById = id => id === 'argon2-worker' ? named : null;
      deriveKEKViaWorker('pw', new Uint8Array(16), { time: 3, mem: 65536, parallelism: 1 }).catch(() => {});
      return { started };
    """
    out = _run(["deriveKEKViaWorker"], f"(() => {{ {script} }})()", {})
    assert out["started"] == ["/static/js/argon2-worker.js?v=0123456789abcdef"]
