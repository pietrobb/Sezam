"""R13 deep d12-tl1 (INV-3, INV-7): one wrong push answer is not a rollback.

The desktop anchors each push on what its answer names: the highest commit_seq
of the accepted objects and the commit token. Both are unsigned
(server/app/unsigned_fields.py). One answer with a wrong commit_seq (or token)
left an anchor no server holds. Every later honest pull asked about it, was
told twice that the server holds no such commit (R11-P0-4's second question
asks about the same anchor), set the rollback flag and stopped; so did every
push. The only way on was the full resync, which sets unsent work aside. The
state machine found it with a lie in PushObjectResult.commit_seq: device B,
flagged, could not found the team log to invite.

Now such an anchor keeps beside it the anchor it replaced and what was sent
since. When a pull reads it as a rollback, the server is asked about the
anchor before the push: if it holds that commit as this device saw it and
serves every object sent since exactly as this device signed it, the answer
was wrong and the pull goes on.

The attack tests: a server that really went back is still seen, whichever of
the two checks it would have to pass; and what the state machine relies on
when it lets a flagged device invite nobody (the narrowed oracle).
"""

from __future__ import annotations

import copy
import json

import pytest

from sezam import cli
from sezam.vault import pending_states
from sezam.vault.sync_client import COMMIT_ANCHOR_META, SERVER_ROLLBACK_META, SyncClient
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_rollback_commit_token_sm7 import _add, _names, _restore, _two_devices, sees_rollback


def _seq_far_ahead(reply):
    for accepted in reply["accepted"]:
        if accepted["commit_seq"] is not None:  # None: nothing to write there any more
            accepted["commit_seq"] += 1000


def _seq_of_the_commit_before(reply):
    for accepted in reply["accepted"]:
        accepted["commit_seq"] -= len(reply["accepted"])


def _other_token(reply):
    reply["commit_token"] = "00" * 16


def _both(reply):
    _seq_far_ahead(reply)
    _other_token(reply)


LIES = {"seq far ahead": _seq_far_ahead, "seq of the commit before": _seq_of_the_commit_before,
        "another token": _other_token, "seq and token": _both}


def _wrong_push_answers(monkeypatch, lie, count=1, carrying="objects"):
    """The next ``count`` answers to POST /api/sync are changed by ``lie``."""
    real = SyncClient._request
    left = [count]

    def request(self, method, path, body=None, *args, **kwargs):
        carries = carrying in (body or {})
        reply = real(self, method, path, body, *args, **kwargs)
        if left[0] and carries and method == "POST" and path == "/api/sync" and (reply or {}).get("accepted"):
            left[0] -= 1
            reply = copy.deepcopy(reply)
            lie(reply)
        return reply

    monkeypatch.setattr(SyncClient, "_request", request)
    return left


def _says_the_server_went_back(vault) -> bool:
    return "server_rollback" in {state.key for state in pending_states.pending_states(vault)}


def _anchor(vault) -> dict:
    return json.loads(vault.db.get_meta(COMMIT_ANCHOR_META) or "{}")


def _server_anchor(db) -> dict:
    last = max(db._storage["commit_log"], key=lambda row: row["last_seq"])
    return {"seq": last["last_seq"], "token": last["token"]}


def _synced(url, tmp_path):
    laptop, phone = _two_devices(url, tmp_path)
    client, phone_client = _client(laptop, url), _client(phone, url)
    # The laptop's last pull confirmed its push of "a"; the phone commits
    # twice more, so the commit before the laptop's next push is the phone's.
    for name in ("p1", "p2"):
        _add(phone, name)
        assert phone_client.push()["accepted"]
    _add(laptop, "a")
    assert client.push()["accepted"]
    client.pull()
    for name in ("p3", "p4"):
        _add(phone, name)
        assert phone_client.push()["accepted"]
    return laptop, phone, client, phone_client


@pytest.mark.parametrize("lie", sorted(LIES))
def test_one_wrong_push_answer_then_an_honest_pull_is_no_rollback(server, tmp_path, monkeypatch, lie):  # noqa: F811
    url, db = server
    laptop, phone, client, phone_client = _synced(url, tmp_path)
    left = _wrong_push_answers(monkeypatch, LIES[lie])
    _add(laptop, "b")
    assert client._push()["accepted"]  # without the pull that ends a push: that one settles it by itself (package 3.2)
    assert left == [0]
    assert _anchor(laptop)["seq"] != _server_anchor(db)["seq"] or _anchor(laptop)["token"] != _server_anchor(db)["token"]

    pulled = client.pull()

    assert not pulled.get("rollback_warning"), pulled
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    assert not _says_the_server_went_back(laptop)
    # The pull went on from the server's own answer, as after any pull.
    assert _anchor(laptop) == _server_anchor(db)
    assert {"a", "b", "p1", "p2", "p3", "p4"} == _names(laptop)
    _add(laptop, "c")
    assert client.push()["accepted"]
    assert not client.pull().get("rollback_warning")
    phone_client.pull()
    assert {"a", "b", "c", "p1", "p2", "p3", "p4"} == _names(phone)
    laptop.lock()
    phone.lock()


def test_one_wrong_push_answer_then_a_push_sends_after_one_sync_again(server, tmp_path, monkeypatch):  # noqa: F811
    """The next push checks the anchor too (409 history_changed) and asks the
    pull; nothing is flagged and the push after it goes out."""
    url, _db = server
    laptop, phone, client, phone_client = _synced(url, tmp_path)
    _wrong_push_answers(monkeypatch, _seq_far_ahead)
    _add(laptop, "b")
    assert client.push()["accepted"]
    _add(laptop, "c")

    pushed = None
    try:
        pushed = client.push()
    except RuntimeError as exc:
        assert "Sync again" in str(exc), exc
    assert pushed is None or not pushed.get("rollback_warning"), pushed
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    if pushed is None:
        assert client.push()["accepted"]
    phone_client.pull()
    assert {"a", "b", "c"} <= _names(phone)
    laptop.lock()
    phone.lock()


def test_a_wrong_answer_to_the_very_first_push_is_no_rollback(server, tmp_path, monkeypatch):  # noqa: F811
    """A device that has pulled nothing yet holds no anchor to fall back on;
    its pull from 0 is served everything, its own objects among it."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("F")
    _add(laptop, "a")
    left = _wrong_push_answers(monkeypatch, _seq_far_ahead)

    cli._server_connect_flow(url, laptop, PASSWORD)

    assert left == [0]
    client = _client(laptop, url)
    assert not client.pull().get("rollback_warning")
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    assert _anchor(laptop) == _server_anchor(db)
    _add(laptop, "b")
    assert client.push()["accepted"]
    laptop.lock()


# ── a server that really went back is still seen ──


def test_a_server_that_lost_the_push_is_a_rollback(server, tmp_path):  # noqa: F811
    """It still holds the anchor from before the push, not what the push sent."""
    url, db = server
    laptop, phone, client, phone_client = _synced(url, tmp_path)
    client.pull()
    backup = copy.deepcopy(db._storage)
    _add(laptop, "lost")
    assert client._push()["accepted"]  # the pull that ends a push did not get through

    _restore(db, backup)
    for name in ("q1", "q2", "q3"):
        _add(phone, name)
        assert phone_client.push()["accepted"]

    assert client.pull().get("rollback_warning")
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is not None
    assert "lost" in _names(laptop) and "q1" not in _names(laptop)  # nothing applied
    _add(laptop, "x")
    refused = client.push()
    assert refused.get("rollback_warning") and not refused["accepted"], refused
    laptop.lock()
    phone.lock()


def test_a_server_that_lost_one_of_two_pushes_is_a_rollback(server, tmp_path):  # noqa: F811
    """What the first push brought is served; what the second brought is not."""
    url, db = server
    laptop, phone, client, phone_client = _synced(url, tmp_path)
    client.pull()
    _add(laptop, "kept")
    assert client._push()["accepted"]  # the pull that ends a push did not get through
    backup = copy.deepcopy(db._storage)
    _add(laptop, "lost")
    assert client._push()["accepted"]

    _restore(db, backup)
    for name in ("q1", "q2", "q3"):
        _add(phone, name)
        assert phone_client.push()["accepted"]

    assert sees_rollback(client)
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is not None
    laptop.lock()
    phone.lock()


def test_a_server_that_went_back_behind_the_last_pull_is_a_rollback_whatever_it_serves(server, tmp_path):  # noqa: F811
    """An admin put back on it what it held of this device's (as a reseed
    does): every object the push sent is served as signed, but the server no
    longer holds the commit this device pulled last."""
    url, db = server
    laptop, phone, client, phone_client = _synced(url, tmp_path)
    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    backup = copy.deepcopy(db._storage)
    _add(phone, "seen")
    assert phone_client.push()["accepted"]
    client.pull()  # the laptop's anchor: a commit the backup does not hold
    _add(laptop, "sent")
    head = db._storage["commit_counter"][0]["next_seq"] - 1
    assert client._push()["accepted"]  # the pull that ends a push did not get through
    rows = [copy.deepcopy(o) for o in db._storage["vault_objects"] if o["commit_seq"] > head]
    assert rows

    _restore(db, backup)
    tablet_client = _client(tablet, url)  # saw nothing the restore took
    for name in ("q1", "q2", "q3"):
        _add(tablet, name)
        assert tablet_client.push()["accepted"]
    counter = db._storage["commit_counter"][0]
    for row in rows:  # put back as they were signed, in a commit of their own
        row["commit_seq"] = counter["next_seq"]
        db._storage["vault_objects"] = [o for o in db._storage["vault_objects"] if o["id"] != row["id"]] + [row]
        counter["next_seq"] += 1
    db._storage["commit_log"].append({
        "last_seq": counter["next_seq"] - 1, "first_seq": counter["next_seq"] - len(rows), "token": "11" * 16,
    })

    assert client.pull().get("rollback_warning")
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is not None
    for vault in (laptop, phone, tablet):
        vault.lock()


def test_a_wrong_answer_to_a_push_with_log_records_still_asks_for_the_full_resync(server, tmp_path, monkeypatch):  # noqa: F811
    """No pull list shows that the server kept team log records: a push that
    carried some (an access) is not vouched for by the objects a list serves."""
    url, _db = server
    laptop, phone, _client_before, _phone_client = _synced(url, tmp_path)
    member_id = _logged_member(url, tmp_path, laptop)
    folder = laptop.create_node("Shared")
    _share_with_logged_member(url, laptop, member_id, folder)
    client = _client(laptop, url)
    client.push()
    client.pull()
    left = _wrong_push_answers(monkeypatch, _seq_far_ahead, carrying="team_log")
    _share_with_logged_member(url, laptop, member_id, folder, "write")
    assert left == [0]

    assert sees_rollback(client)
    laptop.lock()
    phone.lock()


def test_a_wrong_answer_to_a_key_change_moves_no_checkpoint(server, tmp_path, monkeypatch):  # noqa: F811
    """The change is learnt by the pull after it (key_change.py), never from
    the numbers in the answer: a wrong one asks for nothing."""
    url, _db = server
    laptop, phone, client, _phone_client = _synced(url, tmp_path)
    client.pull()
    left = _wrong_push_answers(monkeypatch, _seq_far_ahead)
    change_keys(laptop, PASSWORD, PASSWORD + "-2")
    assert left == [0]
    assert not sees_rollback(_client(laptop, url))
    laptop.lock()
    laptop.unlock(PASSWORD + "-2")
    laptop.lock()
    phone.lock()


# ── what the state machine relies on (server_makes_up_a_member, _waits_for_full_resync) ──


def test_a_device_that_saw_the_server_go_back_invites_nobody_until_its_full_resync(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone, client, phone_client = _synced(url, tmp_path)
    client.pull()
    backup = copy.deepcopy(db._storage)
    _add(laptop, "lost")
    assert client.push()["accepted"]
    _restore(db, backup)
    for name in ("q1", "q2", "q3"):
        _add(phone, name)
        assert phone_client.push()["accepted"]
    assert client.pull().get("rollback_warning")
    invitations = len(db._storage["invitation_tokens"])
    assert client.team_state() is None

    with pytest.raises(RuntimeError, match="--full-resync"):
        client.create_invitation()

    assert len(db._storage["invitation_tokens"]) == invitations
    assert client.team_state() is None  # no log founded on a server that went back
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is not None
    assert _says_the_server_went_back(laptop)
    assert client.full_resync(confirmed=True)["full_resync"]
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    assert client.create_invitation()["invitation_token"]
    laptop.lock()
    phone.lock()
