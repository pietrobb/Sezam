"""Review 11 part 5.6 (R11-P2-6j, W6): the service worker's scope covers the
page.

app.js registered /static/sw.js, and a worker's scope is at most the folder
of its script: /static/. The page lives at /, so the worker never controlled
it and its offline page (spec 7.2) was never shown. The server now serves the
worker at /sw.js and the page registers it there."""

from __future__ import annotations

from fastapi.testclient import TestClient

from server.app import main
from tests.test_review_web import _run, pytestmark  # noqa: F401


def test_the_server_serves_the_worker_at_the_root():
    response = TestClient(main.app).get("/sw.js")  # no lifespan: only the routing is asked
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/javascript")
    assert response.headers["cache-control"] == "no-cache"
    assert response.content == (main._WEB_ROOT / "static" / "sw.js").read_bytes()


def test_the_page_registers_the_worker_whose_scope_is_the_page():
    script = """
      const registered = [];
      navigator = { serviceWorker: { register: url => { registered.push(url); return new Promise(() => {}); } } };
      registerServiceWorker();
      return { registered };
    """
    out = _run(["registerServiceWorker"], f"(() => {{ {script} }})()", {})
    assert out["registered"] == ["/sw.js"]
