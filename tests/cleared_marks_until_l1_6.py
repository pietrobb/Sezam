"""An older server that had cleared its delete marks, made up. Commit L1-6 deletes this file.

No server has cleared a mark since 50f5213, and since L1-5 ours says nothing
of it any more. The programs still read what such a server said
(``gc_floor_seq``, the answer 410, ``collected_object``) until L1-6, and the
tests that hold how they read it need one. ``_OlderServer`` stands before the
real one and says these three things; the marks are gone from the real one.
The list of these tests is in tests/test_the_old_recovery_is_gone.py; no other
test may use this.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs

from server.app.main import app
from server.app.models.schemas import SyncObject
from server.app.routers import sync


def clear_marks(db, remembered: bool = False) -> None:
    """``remembered``: the server kept the number and hash of each item, as the
    last servers that cleared marks did."""
    rows = db._storage["vault_objects"]
    marks = [o for o in rows if o.get("is_deleted")]
    assert marks, "nothing is deleted on this server"
    db._storage["vault_objects"] = [o for o in rows if not o.get("is_deleted")]
    if remembered:
        older(db).known.update({
            o["id"]: {key: o[key] for key in ("version", "payload_hash")}
            for o in marks if o["object_type"] in ("node", "entry")})
    older(db).floor = max(older(db).floor, *(o["commit_seq"] for o in marks))


def older(db) -> _OlderServer:
    """``floor``: the highest number of a mark that is gone. ``known``: what
    the server kept of the items. A test may set both."""
    if not hasattr(db, "older"):
        db.older = _OlderServer(db, app.middleware_stack or app.build_middleware_stack())
        db.older_server.setattr(app, "middleware_stack", db.older)
    return db.older


class _OlderServer:
    def __init__(self, db, real):
        self.db, self.real, self.floor, self.known = db, real, 0, {}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] != "/api/sync":
            return await self.real(scope, receive, send)
        asked = await _body(receive)
        refused = {}
        if scope["method"] == "POST":
            asked = json.loads(asked)
            order = [o["id"] for o in asked["objects"]]
            refused = {o["id"]: result for o in asked["objects"] if (result := self._refusal(o)) is not None}
            assert not (refused and asked.get("atomic_batch")), "an older server refused the whole batch"
            asked["objects"] = [o for o in asked["objects"] if o["id"] not in refused]
            asked = json.dumps(asked).encode()
        status, headers, answer = await _ask(self.real, scope, asked, receive)
        if status == 200:
            answer = json.loads(answer)
            if scope["method"] == "POST":
                for result in answer["accepted"]:
                    self.known.pop(result["id"], None)
                conflicts = [*refused.values(), *answer["conflicts"]]
                answer["conflicts"] = sorted(conflicts, key=lambda c: order.index(c["id"]) if c["id"] in order else -1)
            else:
                query = parse_qs(scope["query_string"].decode())
                if 0 < int(query["since_commit_seq"][0]) < self.floor and query.get("full_resync") != ["true"]:
                    status, answer = 410, {"detail": "Data too old. Explicit full resync required."}
                else:
                    answer["gc_floor_seq"] = self.floor
            answer = json.dumps(answer).encode()
        await send({"type": "http.response.start", "status": status, "headers": _headers(headers, answer)})
        await send({"type": "http.response.body", "body": answer})

    def _refusal(self, sent: dict):
        """Of a change that does not stand on what the server kept of the item."""
        kept = self.known.get(sent["id"])
        if kept is None or any(row["id"] == sent["id"] for row in self.db._storage["vault_objects"]):
            return None
        obj = SyncObject(**sent)
        if obj.version > kept["version"] and sync._builds_on(
                obj, obj.object_type, kept["version"], kept["payload_hash"]):
            return None
        return sync.PushObjectResult(
            id=obj.id, error="conflict", code="collected_object",
            server_version=kept["version"], server_payload_hash=kept["payload_hash"]).model_dump()


async def _body(receive) -> bytes:
    body, more = b"", True
    while more:
        message = await receive()
        body, more = body + message.get("body", b""), message.get("more_body", False)
    return body


def _headers(headers, body: bytes) -> list:
    return [(name, value) for name, value in headers if name.lower() != b"content-length"] + [
        (b"content-length", str(len(body)).encode())]


async def _ask(real, scope, body: bytes, receive):
    """What the real server answers, whole."""
    first = [{"type": "http.request", "body": body, "more_body": False}]
    said = []

    async def request():
        return first.pop() if first else await receive()

    async def answer(message):
        said.append(message)

    await real({**scope, "headers": _headers(scope["headers"], body)}, request, answer)
    return said[0]["status"], said[0]["headers"], b"".join(m.get("body", b"") for m in said[1:])
