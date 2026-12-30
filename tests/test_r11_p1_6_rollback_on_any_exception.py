"""R11-P1-6 (review 11 of de4a8891): a transaction is rolled back on any
exception, not only on ``Exception``.

A ``PanicException`` from the PyO3 core, Ctrl-C (KeyboardInterrupt) on the
desktop and a cancelled request (asyncio.CancelledError) on the server are
BaseExceptions: ``except Exception: rollback; raise`` let them pass and left
the transaction open on the shared connection (the next statement of the
same vault, or the next request on that pooled connection, ran inside it).
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path

import pytest

from sezam.vault.revocation import grant_member
from sezam.vault.sync_client import SyncClient
from tests.test_archived_key_bound_v4 import _bob_desktop
from tests.test_grant_folder_access import _yes, team  # noqa: F401  (fixture)
from tests.test_integration_client_server import server  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [*sorted((ROOT / "src" / "sezam").rglob("*.py")), *sorted((ROOT / "server" / "app").rglob("*.py"))]


def _calls_rollback(node: ast.AST) -> bool:
    """A rollback call in ``node``, not counting one a nested try handles."""
    if isinstance(node, ast.Try):
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "rollback":
        return True
    return any(_calls_rollback(child) for child in ast.iter_child_nodes(node))


def _rolls_back(handler: ast.ExceptHandler) -> bool:
    return any(_calls_rollback(stmt) for stmt in handler.body)


def _catches_everything(handler: ast.ExceptHandler) -> bool:
    kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(kind is None or (isinstance(kind, ast.Name) and kind.id == "BaseException") for kind in kinds)


def test_every_rollback_handler_catches_base_exceptions():
    narrow = []
    for path in SOURCES:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Try):
                continue
            rolling = [h for h in node.handlers if _rolls_back(h)]
            if rolling and not any(_catches_everything(h) for h in node.handlers):
                narrow.append(f"{path.relative_to(ROOT)}:{rolling[0].lineno}")
    assert not narrow, "rolls back on Exception only (a BaseException leaves it open):\n" + "\n".join(narrow)


def test_a_base_exception_in_a_pull_leaves_no_transaction_open(team, tmp_path, monkeypatch):  # noqa: F811
    url, _, admin, admin_client, bob_id, folders = team
    admin_client.approve_user(bob_id)
    grant_member(admin, admin_client, bob_id, folders["Ops"], confirm_fingerprint=_yes)
    bob, client = _bob_desktop(tmp_path, url)
    try:
        def interrupted(self, obj):
            raise KeyboardInterrupt

        monkeypatch.setattr(SyncClient, "_apply_pulled_object", interrupted)
        with pytest.raises(KeyboardInterrupt):
            client.pull()
        assert not bob.db.conn.in_transaction
        monkeypatch.undo()
        assert client.pull()["pulled"]
    finally:
        bob.lock()


class _Conn:
    def __init__(self):
        self.calls = []

    async def begin(self):
        self.calls.append("begin")

    async def commit(self):
        self.calls.append("commit")

    async def rollback(self):
        self.calls.append("rollback")


class _Pool:
    def __init__(self, conn):
        self.conn = conn

    async def acquire(self):
        return self.conn

    def release(self, conn):
        conn.calls.append("release")


def test_a_cancelled_server_transaction_rolls_back():
    from server.app.database import Database

    conn = _Conn()
    db = Database(config=None)
    db._pool = _Pool(conn)
    db._seen_whole.add(conn)  # served before (server/app/whole.py)

    async def cancelled():
        async with db.transaction():
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancelled())
    assert conn.calls == ["begin", "rollback", "release"]
