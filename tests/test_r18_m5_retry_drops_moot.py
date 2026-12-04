"""R18-M5 (review f474fc4, deep case 0): 'sezam team-log retry' must clear what can never land.

A change set aside because the log can never take it (``folder_key_moved``: the
folder went on to another key; ``removed_meanwhile``: another device removed
the member a queued add would bring back) was put back in the queue by the
retry and set aside again at the next push, for good: the deep run's settle
kept a folder.key that no retry cleared. The retry now judges each change on
the log as it is: one the log can never take is dropped with the changes made
with it, and named; the rest is queued again.
"""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.models import new_ulid
from sezam.vault import revocation
from sezam.vault.team_log_local import _set_aside
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review10_team_queue import _aside, _offline_team_log
from tests.test_review9_team_log_durability import _post_elsewhere
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _carol, _member, _ops


def _moved_folder_key(admin, client, bob) -> tuple[str, list]:
    """A first folder.key (and the access.set made with it) for a folder the
    log already holds under another key, set aside as folder_key_moved."""
    ops = _ops(admin)
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), ops, "read")
    batch = new_ulid()
    stale = [
        ["folder.key", {"folder": ops, "dek_id": new_ulid(), "prev_dek_id": None, "_batch": batch}],
        ["access.set", {"folder": ops, "user_id": bob.db.get_meta("user_id"), "level": "write", "_batch": batch}],
    ]
    _set_aside(client._db, [
        {"change": stale[0], "reason": "team log record 9: folder_key_moved"},
        {"change": stale[1], "reason": "goes with a refused change made with it: folder_key_moved"},
    ])
    return ops, stale


def test_retry_drops_a_folder_key_the_log_moved_past(team):  # noqa: F811
    db, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    ops, stale = _moved_folder_key(admin, client, bob)
    key = client.team_state().folders[ops]

    retried = client.retry_set_aside_team_changes()
    client.push()

    # f474fc4: queued again, set aside again at the push, on every retry.
    assert client.set_aside_team_changes() == [] and client.pending_team_changes() == []
    queued, dropped = retried
    assert (queued, [item["change"] for item in dropped]) == (0, stale)
    assert client.team_state().folders[ops] == key
    assert client.team_state().access[ops] == {bob.db.get_meta("user_id"): "read"}


def test_retry_drops_an_add_of_a_member_removed_meanwhile(team, server, tmp_path, monkeypatch):  # noqa: F811
    url, _ = server
    db, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    carol = _carol(url, client, tmp_path, monkeypatch)
    carol_id = carol.db.get_meta("user_id")
    real = _offline_team_log(client, monkeypatch)
    with pytest.raises(RuntimeError, match="Network error"):
        client.append_team_log([("member.add", _member(carol))])
    monkeypatch.setattr(client, "_request", real)
    _post_elsewhere(client, real, [("member.add", _member(carol)), ("member.remove", {"user_id": carol_id})])
    client.push()
    assert _aside(client) == [["member.add", _member(carol)]]

    retried = client.retry_set_aside_team_changes()
    client.push()

    assert client.set_aside_team_changes() == [] and client.pending_team_changes() == []
    queued, dropped = retried
    assert queued == 0 and "removed_meanwhile" in dropped[0]["reason"]
    assert not client.team_state().members[carol_id].active
    carol.lock()


def test_cli_retry_names_what_it_dropped(team, monkeypatch):  # noqa: F811
    db, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    _moved_folder_key(admin, client, bob)
    monkeypatch.setattr(cli, "_open_vault", lambda: admin)
    monkeypatch.setattr(cli, "_unlock_vault_fresh", lambda vault: None)
    monkeypatch.setattr(admin, "lock", lambda: None)

    out = CliRunner().invoke(cli.main, ["team-log", "retry"])

    assert out.exit_code == 0, out.output
    assert "0 team change(s) queued again" in out.output
    assert "2 dropped" in out.output and "folder_key_moved" in out.output
    assert client.set_aside_team_changes() == []
