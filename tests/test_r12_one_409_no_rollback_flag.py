"""Review 12 of d70aba5 (low-medium), desktop: one 409 is not a rollback.

R11-P0-4 made one unsigned pull reply showing a rollback ask the server
again. A push answered with 409 history_changed (as unsigned) still set the
rollback flag at once; the flag skips that second question, so one more lying
pull reply asked for the full resync that sets the unsent work aside.

Now the 409 asks the pull, whose gate asks again; only a server that went
back sets the flag.
"""

from __future__ import annotations

import copy
import json

from sezam.vault.sync_client import SERVER_ROLLBACK_META, ServerError, SyncClient
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_r11_rollback_one_reply import _lie_once, _synced
from tests.test_rollback_commit_token_sm7 import _add, _names, _restore, _two_devices


def _refuse_one_push(monkeypatch):
    real = SyncClient._request
    left = [1]

    def request(self, method, path, *args, **kwargs):
        if left[0] and method == "POST" and path == "/api/sync":
            left[0] -= 1
            body = json.dumps({"detail": "history changed", "code": "history_changed"})
            raise RuntimeError("Server error 409") from ServerError(409, body)
        return real(self, method, path, *args, **kwargs)

    monkeypatch.setattr(SyncClient, "_request", request)
    return left


def test_one_409_then_one_lying_pull_reply_set_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    laptop, phone, client = _synced(url, tmp_path)
    refused = _refuse_one_push(monkeypatch)
    _add(laptop, "b")

    pushed = None
    try:
        pushed = client.push()
    except RuntimeError:
        pass  # nothing was sent; the push says so
    assert refused == [0]
    assert pushed is None or not pushed.get("accepted"), pushed
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None

    lie = _lie_once(monkeypatch, head_commit_seq=0)
    pulled = client.pull()
    assert lie == [0]
    assert not pulled.get("rollback_warning"), pulled
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    assert client.push()["accepted"]
    _client(phone, url).pull()
    assert "b" in _names(phone)


def test_a_409_from_a_server_that_went_back_still_stops_the_push(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    backup = copy.deepcopy(db._storage)
    client = _client(laptop, url)
    _add(laptop, "lost")
    client.push()
    client.pull()
    _restore(db, backup)
    phone_client = _client(phone, url)
    for name in ("p1", "p2", "p3"):
        _add(phone, name)
        phone_client.push()
    _add(laptop, "x")

    pushed = client.push()

    assert pushed.get("rollback_warning") and not pushed["accepted"], pushed
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is not None
    phone_client.pull()
    assert "x" not in _names(phone)
