"""Only a pull ends or moves an unsent edit (package 3.2, part B1).

"The server took it, no pull yet", "the answer was lost" and "the request was
lost" are one state: the edit stays marked unsent and is sent again. Before,
"accepted" ended it on the word of one unsigned answer, and a colleague's
change that came with the next pull took the place of what was typed here.
"""

from __future__ import annotations

import pytest

from sezam.vault import outbox
from sezam.vault.sync_client import SyncClient
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_lost_update_base_version_sm1 import _set, _two_devices


@pytest.fixture
def two(server, tmp_path):  # noqa: F811
    """(url, laptop, phone, entry): two desktops of one account, in step."""
    url, _db = server
    laptop, phone, entry = _two_devices(url, tmp_path)
    yield url, laptop, phone, entry
    laptop.lock()
    phone.lock()


def _unsent(vault):
    return outbox.queued_ids(vault.db, "entries") | outbox.queued_ids(vault.db, "nodes")


def _value(vault, entry):
    return vault.get_field_value(entry, "password")


def _asked(client):
    return [c["id"] for c in client.get_pull_conflicts()]


def _no_pull(client, monkeypatch):
    """The server answers a push and then no pull."""
    real = client._request

    def request(method, path, *args, **kwargs):
        if method == "GET" and path.startswith("/api/sync?"):
            raise RuntimeError("no connection")
        return real(method, path, *args, **kwargs)

    monkeypatch.setattr(client, "_request", request)
    return lambda: monkeypatch.setattr(client, "_request", real)


def _held(url, vault, entry):
    """The item as the server has it."""
    return next(o for o in _client(vault, url)._fetch_pull_pages(0, full_resync=True)["objects"] if o["id"] == entry)


def test_what_a_colleague_writes_on_top_before_my_pull_is_a_question(two, monkeypatch):
    url, laptop, phone, entry = two
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)
    back = _no_pull(client, monkeypatch)
    try:
        assert [a["id"] for a in client.push()["accepted"] if a["id"] == entry] == [entry]
    except RuntimeError:  # a program that ends the push with the failed pull
        pass
    back()

    colleague = _client(phone, url)
    colleague.pull()
    _set(phone, entry, "typed on top")
    assert colleague.push()["conflicts"] == []

    client.pull()
    assert _asked(client) == [entry]
    assert _value(laptop, entry) == "typed here"


def test_accepted_ends_nothing_and_sent_again_it_is_already_there(two, monkeypatch):
    url, laptop, phone, entry = two
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)
    back = _no_pull(client, monkeypatch)
    first = client.push()
    assert "no connection" in first["not_confirmed"] and _unsent(laptop) == {entry}
    there = _held(url, phone, entry)
    assert client.push()["conflicts"] == [] and _unsent(laptop) == {entry}
    assert _held(url, phone, entry) == there  # nothing new: the same number, bytes and commit

    back()
    assert "not_confirmed" not in client.push() and _unsent(laptop) == set()
    assert _held(url, phone, entry) == there and _value(laptop, entry) == "typed here"


def test_what_was_typed_on_goes_on_top_of_what_was_accepted(two, monkeypatch):
    url, laptop, phone, entry = two
    client = _client(laptop, url)
    _set(laptop, entry, "typed first")
    back = _no_pull(client, monkeypatch)
    client.push()
    back()
    _set(laptop, entry, "typed on")
    result = client.push()  # refused for its base, the pull brings my own copy, sent again
    assert result["conflicts"] == [] and entry in [a["id"] for a in result["accepted"]]
    assert _unsent(laptop) == set() and _asked(client) == []
    _client(phone, url).pull()
    assert _value(phone, entry) == "typed on"


def test_an_edit_with_an_open_question_stays_and_is_named(two, monkeypatch):
    url, laptop, phone, entry = two
    _set(phone, entry, "colleague")
    assert _client(phone, url).push()["conflicts"] == []
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)
    assert [c["id"] for c in client.push()["conflicts"]] == [entry] == _asked(client)
    question = client.get_pull_conflicts()

    sent, send = [], client._send_push
    monkeypatch.setattr(client, "_send_push", lambda objects, *args: (
        sent.extend(o["id"] for o in objects), send(objects, *args))[1])
    other = laptop.create_node("Another")
    again = client.push()
    assert other in sent and entry not in sent
    assert again["conflicts"] == [{"id": entry, "error": "conflict", "server_version": question[0]["server_version"],
                                   "server_payload_hash": question[0]["server_payload_hash"]}]
    assert client.get_pull_conflicts() == question and _value(laptop, entry) == "typed here"
    assert "message" not in client.push()  # not "Nothing to push"


def test_keep_mine_seals_nothing_and_the_push_numbers_it(two, monkeypatch):
    """Also while the folder's new key is not here: nothing has to open."""
    url, laptop, phone, entry = two
    for text in ("colleague 1", "colleague 2", "colleague 3"):
        _set(phone, entry, text)
    assert _client(phone, url).push()["conflicts"] == []
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)
    client.push()
    theirs = client.get_pull_conflicts()[0]
    before = dict(laptop.db.fetchone("SELECT * FROM entries WHERE id = ?", (entry,)))

    with monkeypatch.context() as m:
        m.setattr(laptop.dek_mgr, "unlock_dek", lambda dek_id: pytest.fail("a key was asked for"))
        client.resolve_conflict(entry, "local")
    after = dict(laptop.db.fetchone("SELECT * FROM entries WHERE id = ?", (entry,)))
    base = {"base_version": theirs["server_version"], "base_hash": theirs["server_payload_hash"],
            "base_parent": theirs["server_parent_ref"]}
    assert after == {**before, **base} and _asked(client) == [] and _value(laptop, entry) == "typed here"
    assert after["version"] < theirs["server_version"]

    assert client.push()["conflicts"] == [] and _unsent(laptop) == set()
    assert _held(url, phone, entry)["version"] == theirs["server_version"] + 1
    _client(phone, url).pull()
    assert _value(phone, entry) == "typed here"


@pytest.fixture
def asked(two):
    """A question about the colleague's second change; the pull serves copies of it."""
    url, laptop, phone, entry = two
    colleague = _client(phone, url)
    _set(phone, entry, "colleague 1")
    colleague.push()
    older = _held(url, phone, entry)
    _set(phone, entry, "colleague 2")
    colleague.push()
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)
    client.push()
    assert _asked(client) == [entry]
    client._equivocations = []
    return client, laptop, entry, older, _held(url, phone, entry)


def _pulled(client, obj):
    with client._db.transaction():
        client._apply_pulled_object(obj)


def test_a_question_is_about_the_newest_copy_seen(asked):
    client, laptop, entry, older, newest = asked
    question = client.get_pull_conflicts()
    _pulled(client, older)
    assert client.get_pull_conflicts() == question and client._equivocations == []

    for other in ({"payload": older["payload"], "payload_hash": older["payload_hash"]}, {"is_deleted": 1},
                  {"parent_ref": laptop.db.get_meta("root_node_id")}):
        _pulled(client, {**newest, **other})
        assert client.get_pull_conflicts() == question
        told = client._equivocations.pop()
        assert (told["id"], told["version"]) == (entry, newest["version"]) and not client._equivocations
    _pulled(client, newest)
    assert _asked(client) == [entry] and client._equivocations == []


def test_a_question_goes_when_the_pull_ends_the_mark_or_moves_the_base(asked):
    client, laptop, entry, _older, newest = asked
    db = laptop.db
    mine = db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))["version"]
    me = {"signature_user_id": client._user_id, "version": newest["version"] + 1}
    # My own push of before, on top of the colleague's copy: it becomes the base.
    db.execute("INSERT INTO object_sent_version (object_id, version, payload_hash) VALUES (?, ?, ?)",
               (entry, me["version"], newest["payload_hash"]))
    _pulled(client, {**newest, **me})
    assert _asked(client) == [] and _unsent(laptop) == {entry} and _value(laptop, entry) == "typed here"
    row = db.fetchone("SELECT version, base_version FROM entries WHERE id = ?", (entry,))
    assert (row["version"], row["base_version"]) == (mine, me["version"])


def test_a_question_whose_copy_is_the_base_stays(asked):
    """The stored re-key asks it on purpose (sync_held_edits._restore_held_edits)."""
    client, laptop, entry, _older, newest = asked
    laptop.db.execute("UPDATE entries SET base_version = ?, base_hash = ? WHERE id = ?",
                      (newest["version"], newest["payload_hash"], entry))
    _pulled(client, newest)
    assert _asked(client) == [entry] and _unsent(laptop) == {entry}


def test_the_same_number_with_other_content_is_signed_again(two):
    """The push remembers what it signed by the row, not by its number."""
    url, laptop, _phone, entry = two
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)

    def signed():
        return next(o for o in client._collect_dirty_objects() if o["id"] == entry)

    first = signed()
    assert signed() is first
    other = laptop.create_node("Another", laptop.db.get_meta("root_node_id"))
    laptop.db.execute("UPDATE entries SET node_id = ? WHERE id = ?", (other, entry))
    assert signed()["parent_ref"] == other
    laptop.db.execute("UPDATE entries SET encrypted_data = encrypted_meta WHERE id = ?", (entry,))
    second = signed()
    assert second["version"] == first["version"] and second["payload_hash"] != first["payload_hash"]


def _requests(client, monkeypatch):
    asked_for, real = [], client._request
    monkeypatch.setattr(client, "_request", lambda method, path, *args, **kwargs: (
        asked_for.append((method, path.split("?")[0])), real(method, path, *args, **kwargs))[1])
    return asked_for


def test_when_a_push_pulls(two, monkeypatch):
    url, laptop, _phone, entry = two
    client = _client(laptop, url)
    client.pull()
    requests = _requests(client, monkeypatch)
    assert client.push() == {"accepted": [], "conflicts": [], "message": "Nothing to push"}
    assert ("GET", "/api/sync") not in requests and ("POST", "/api/sync") not in requests

    _set(laptop, entry, "typed here")
    client.push()
    assert [r for r in requests if r[1] == "/api/sync"] == [("POST", "/api/sync"), ("GET", "/api/sync")]


@pytest.mark.parametrize("held_back", ["reseed", "went_back"])
def test_no_pull_during_a_re_seed_or_after_the_server_went_back(two, monkeypatch, held_back):
    url, laptop, _phone, entry = two
    _set(laptop, entry, "typed here")
    client = _client(laptop, url)
    monkeypatch.setattr(client, "pull", lambda: pytest.fail("the push pulled"))
    if held_back == "reseed":
        monkeypatch.setattr("sezam.vault.pending_states.reseed_state", lambda db: "push 1")
        assert client.push()["conflicts"] == []
    else:
        warning = {"accepted": [], "conflicts": [], "rollback_warning": "the server went back"}
        monkeypatch.setattr(client, "_push_round", lambda: warning)
        assert client.push()["rollback_warning"] == "the server went back"
    assert _unsent(laptop) == {entry}


def test_at_most_three_rounds(two, monkeypatch):
    url, laptop, _phone, entry = two
    client = _client(laptop, url)
    _set(laptop, entry, "typed 0")
    rounds, once, pull = [], client._push_round, client.pull

    def typing_meanwhile():
        done = pull()
        _set(laptop, entry, f"typed {len(rounds)}")
        return done

    def refused():
        rounds.append(1)
        return {**once(), "conflicts": [{"id": entry, "error": "conflict"}]}

    monkeypatch.setattr(client, "_push_round", refused)
    monkeypatch.setattr(client, "pull", typing_meanwhile)
    client.push()
    assert len(rounds) == 3 and _unsent(laptop) == {entry} and _value(laptop, entry) == "typed 3"


def test_what_the_server_refuses_for_good_is_asked_once(two, monkeypatch):
    """A round more is for an edit the pull made ready; the same request gets the same answer."""
    url, laptop, _phone, entry = two
    client, sent = _client(laptop, url), []
    _set(laptop, entry, "typed")

    def refuses(objects, *_args, **_kwargs):
        sent.extend(obj["id"] for obj in objects)
        return {"accepted": [], "conflicts": [{"id": entry, "error": "write_acl denied"}]}

    monkeypatch.setattr(client, "_send_push", refuses)
    assert [c["id"] for c in client.push()["conflicts"]] == [entry] and sent.count(entry) == 1
    assert _unsent(laptop) == {entry} and _value(laptop, entry) == "typed"


def test_what_the_closing_pulls_had_to_say_is_passed_on(two, monkeypatch):
    """What one pull tells once is not lost with the round, and 'sezam push' shows it."""
    from sezam.vault.revocation import push_report

    url, laptop, _phone, entry = two
    client = _client(laptop, url)
    _set(laptop, entry, "typed 0")
    back = _no_pull(client, monkeypatch)
    client.push()
    back()
    _set(laptop, entry, "typed on")  # refused once, a second round follows
    pull, pulls = client.pull, []

    def telling():
        pulls.append(1)
        return {**pull(), **({"equivocations": [{"id": "ITEM"}]} if len(pulls) == 1 else {})}

    monkeypatch.setattr(client, "pull", telling)
    result = client.push()
    assert len(pulls) == 2 and result["pulled"]["equivocations"] == [{"id": "ITEM"}]
    assert any("ITEM" in line for warning, line in push_report(laptop, result) if warning)

    _set(laptop, entry, "typed again")
    monkeypatch.setattr(client, "pull", lambda: (_ for _ in ()).throw(KeyError("no such folder")))
    result = client.push()
    assert [a["id"] for a in result["accepted"] if a["id"] == entry] == [entry]
    assert any("not confirmed yet" in line and "no such folder" in line
               for warning, line in push_report(laptop, result) if warning)
