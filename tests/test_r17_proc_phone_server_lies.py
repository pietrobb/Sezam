"""Review 10 section 7 point 4 (INV-3): the lying server for the phone too.

Each hint of the register's mobile entries (server/app/unsigned_fields.py
CLIENT_FIELDS["mobile"]) is lied about once, in one of tamper's three ways by
turn, while the real phone (flutter test, mobile/test/phone_server_lies_test.dart)
signs in, pulls and pushes a write it queued. The lie is in the server's
answer (tests/server_field_lies.ReplyLiar), so the phone's own code reads
it. The phone may refuse; it must not fail with a programming error or hang,
an honest sign-in opens it again, and every write it queued reaches the
server, where Carol's desktop reads it.
"""

from __future__ import annotations

import pytest

import server.app.main as server_main
from sezam.vault.team_migration import found_team_log
from tests import server_field_lies as field_lies
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import PASSWORD, _client
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, team  # noqa: F401  (fixture)
from tests.test_team_log_migration import org  # noqa: F401  (fixture)

PHONE_TEST = "test/phone_server_lies_test.dart"
KEYS = field_lies.CLIENT_GENERIC["mobile"]


@pytest.fixture
def liar(monkeypatch):
    """The server fixture serves server.app.main.app: make that the liar.
    Requested before ``server`` so it is in place when the server starts."""
    wrapped = field_lies.ReplyLiar(server_main.app)
    monkeypatch.setattr(server_main, "app", wrapped)
    return wrapped


def test_a_lie_in_a_hint_does_not_break_the_phone(liar, org, server, tmp_path):  # noqa: F811
    db, admin, admin_client, _bob, _bob_client, carol, _ids, _ops, _dan = org
    found_team_log(admin, admin_client, lambda _uid, _fp: True)
    _confirm_founder(admin, carol)
    carol_client = _client(carol, server[0])
    carol_client.pull()
    carol_client.push()  # her account's root is on the server

    lied: dict[str, list[str]] = {key: [] for key in KEYS}

    def lie(i: int):
        return lambda: setattr(liar, "lie", (KEYS[i], i % 3, lied[KEYS[i]]))

    def honest():
        liar.lie = None

    steps = {}
    for i in range(len(KEYS)):
        steps[f"lie{i}"] = lie(i)
        steps[f"honest{i}"] = honest
    out = _phone(server[0], tmp_path, {"username": "carol", "password": PASSWORD, "keys": KEYS},
                 steps, PHONE_TEST)
    liar.lie = None
    assert "All tests passed!" in out, out
    assert any(lied.values()), "the liar changed no reply: the test reached nothing"

    carol_client.pull()
    for i in range(len(KEYS)):
        assert carol.find_entry_by_path(f"lie {i}")["fields"][0]["value"] == f"queued {i}"
