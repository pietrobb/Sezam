"""docs/ROOT_CAUSE_PLAN.md S4 (INV-3), review e443cbc goal #428: a lie in
one field of server/app/unsigned_fields.py.

Every hint or signed field the register lists without a lie of its own is
changed in the server's replies by the state machine rule
``server_lies_in_a_field``. Which
replies carry a field comes from the app's routes, as in
tests/test_unsigned_fields.py.
"""

from __future__ import annotations

import json
import re

from fastapi.routing import APIRoute

from server.app.main import app
from server.app.unsigned_fields import CLIENT_FIELDS, FIELDS, HINT, SIGNED
from tests.test_unsigned_fields import _models


def _generic(fields) -> list[str]:
    return sorted(key for key, entry in fields.items() if entry.trust in (HINT, SIGNED) and not entry.lies)


# The hints and signed fields without a rule of their own: a lie in a signed
# one must be refused by its check. The desktop's, and (review 10 section 7
# point 4) the web's and the phone's, which a lying server reaches through
# the server itself (ReplyLiar), not through a client's request method.
GENERIC = _generic(FIELDS)
CLIENT_GENERIC = {client: _generic(fields) for client, fields in CLIENT_FIELDS.items()}
_KEYS = set(FIELDS).union(*CLIENT_FIELDS.values())


def _targets() -> dict[str, list[tuple[str, re.Pattern, frozenset | None, str]]]:
    """Register key -> (method, path pattern, the model's fields or None for a
    top-level key of a plain dict reply, field)."""
    targets: dict[str, list] = {}
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        pattern = re.compile("^" + re.sub(r"\{[^}]+\}", "[^/?]+", route.path) + r"(\?.*)?$")
        methods = sorted(route.methods - {"HEAD"})
        if route.response_model is None:
            for method in methods:
                prefix = f"{method} {route.path} ."
                for key in _KEYS:
                    if key.startswith(prefix):
                        targets.setdefault(key, []).append((method, pattern, None, key[len(prefix):]))
            continue
        models: dict = {}
        _models(route.response_model, models)
        for name, model in models.items():
            for field in model.model_fields:
                for method in methods:
                    targets.setdefault(f"{name}.{field}", []).append(
                        (method, pattern, frozenset(model.model_fields), field))
    return targets


TARGETS = _targets()


def _lie(value, how: int):
    """Another value of the same kind: ``how`` picks which."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return (value + 1000, 0, value - 1)[how]
    if isinstance(value, str):
        if re.fullmatch(r"[0-9a-f]+", value) and value:
            flipped = "0" if value[-1] != "0" else "1"
            return (value[:-1] + flipped, "", value[::-1])[how]
        return (value + "x", "", value[::-1])[how]
    if isinstance(value, list):
        return ([], value[::-1], value[:1] * 2)[how]
    if isinstance(value, dict):
        return ({}, {**value, "x": 1}, {})[how]
    return value


def _walk(node, fields, field, how, top: bool) -> int:
    changed = 0
    if isinstance(node, dict):
        if field in node and (fields is None and top or fields is not None and set(node) <= fields):
            lied = _lie(node[field], how)
            if lied != node[field]:
                node[field] = lied
                changed += 1
        if fields is not None:
            for value in node.values():
                changed += _walk(value, fields, field, how, False)
    elif isinstance(node, list) and fields is not None:
        for value in node:
            changed += _walk(value, fields, field, how, False)
    return changed


def tamper(key: str, method: str, path: str, reply, how: int) -> int:
    """Change ``key`` in ``reply`` (in place) when it answers ``method path``;
    how many values changed."""
    changed = 0
    for want, pattern, fields, field in TARGETS.get(key, ()):
        if want == method and pattern.match(path):
            changed += _walk(reply, fields, field, how, True)
    return changed


class ReplyLiar:
    """An ASGI wrapper around the server: while ``lie`` is (key, how, lied),
    every JSON reply carrying ``key`` has it changed (tamper) and the request
    is added to ``lied``. Whichever client asks, the browser's fetch or the
    phone's http, gets the lie; None passes everything through."""

    def __init__(self, inner):
        self.inner = inner
        self.lie: tuple[str, int, list] | None = None
        # The server is unreachable: every request gets 503 (the state
        # machine's kill switch with the server down).
        self.down = False

    async def __call__(self, scope, receive, send):
        if self.down and scope["type"] == "http":
            await send({"type": "http.response.start", "status": 503,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"detail": "down (test)"}'})
            return
        lie = self.lie
        if lie is None or scope["type"] != "http":
            await self.inner(scope, receive, send)
            return
        key, how, lied = lie
        query = scope.get("query_string") or b""
        path = scope["path"] + (f"?{query.decode()}" if query else "")
        start: dict = {}
        chunks: list[bytes] = []

        async def capture(message):
            if message["type"] == "http.response.start":
                start.update(message)
                return
            if message["type"] != "http.response.body":
                await send(message)
                return
            chunks.append(message.get("body", b""))
            if message.get("more_body"):
                return
            body = b"".join(chunks)
            headers = list(start.get("headers", []))
            if dict(headers).get(b"content-type", b"").startswith(b"application/json") and body:
                try:
                    reply = json.loads(body)
                except ValueError:
                    reply = None
                if reply is not None and tamper(key, scope["method"], path, reply, how):
                    lied.append(f"{scope['method']} {scope['path']}")
                    body = json.dumps(reply).encode()
                    headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
                    headers.append((b"content-length", str(len(body)).encode()))
            await send({**start, "headers": headers})
            await send({"type": "http.response.body", "body": body})

        await self.inner(scope, receive, capture)
