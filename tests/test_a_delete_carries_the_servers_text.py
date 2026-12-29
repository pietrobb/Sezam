"""The request for a delete carries the text and the folder of the copy it was
made on, never what was typed since (package 3.2, part B2;
vault/sync_collect.py ``_carries``).

What was typed stays in the row here, and the trash of this device brings it
back. An item that never left the device is not sent when it is deleted.
"""

from __future__ import annotations

import base64

import pytest
from click.testing import CliRunner

from sezam import cli, key_vouchers
from sezam.vault import oplock, outbox, pending_states, revocation, trash
from sezam.vault.schema import row_payload
from sezam.vault.sync_writers import REFUSED_COPIES_META
from tests.test_integration_client_server import _client, server  # noqa: F401  (server: fixture)
from tests.test_only_the_sender_gives_the_key import (  # noqa: F401  (team, requests: fixtures)
    _held,
    _opened,
    _row,
    _typed,
    _unsent,
    _value,
    _without_key,
    lose_the_new_key,
    requests,
    team,
)
from tests.test_r13_web_rebase_over_a_forged_move import _forge
from tests.test_rekey_rebase_review8 import _server_object


def _payload(obj):
    return base64.b64decode(obj["payload"]) if isinstance(obj["payload"], str) else bytes(obj["payload"])


def _sent(requests, item):  # noqa: F811
    return [o for o in requests if o["id"] == item]


def _live(vault, folder):
    return {e["name"] for e in vault.list_entries(folder)}


def test_the_request_has_the_text_the_server_has_and_the_trash_what_was_typed(team, requests):  # noqa: F811
    t = team
    before = _held(t.admin, t.url, t.own)
    t.admin.update_entry(t.own, name="typed name", fields=_typed("typed, then deleted"))
    t.admin.delete_entry(t.own)
    result = t.client.push()
    assert result["conflicts"] == [] and _unsent(t.admin) == set()
    [delete] = _sent(requests, t.own)
    assert delete["is_deleted"] and delete["version"] == 3
    assert (_payload(delete), delete["parent_ref"]) == (_payload(before), before["parent_ref"])
    t.second_client.pull()
    assert "own" not in _live(t.second, t.mine)
    assert t.second_client.get_pull_conflicts() == []
    assert [i["name"] for i in trash.list_trash(t.second)] == ["own"]

    # Nothing of it looks changed to this device: not the whole list again, not a restore.
    t.admin.db.set_meta("last_known_commit_seq", "0")
    pulled = t.client.pull()
    assert not pulled.get("equivocations") and t.client.get_pull_conflicts() == []
    assert [i["name"] for i in trash.list_trash(t.admin)] == ["typed name"]
    trash.restore_entry(t.admin, t.own)
    assert _value(t.admin, t.own) == "typed, then deleted"
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    t.second_client.pull()
    assert _value(t.second, t.own) == "typed, then deleted"


@pytest.mark.parametrize("here", ["not_sent", "accepted_not_pulled"])
def test_restored_before_the_delete_arrived_it_goes_up_with_what_was_typed(team, requests, monkeypatch, here):  # noqa: F811
    """Accepted and not pulled, my own delete is a question (an accepted limit
    of the design): both texts are there, and "keep mine" sends what was typed."""
    t = team
    t.admin.update_entry(t.own, fields=_typed("typed"))
    t.admin.delete_entry(t.own)
    if here == "accepted_not_pulled":
        with monkeypatch.context() as m:
            m.setattr(t.client, "pull", lambda: (_ for _ in ()).throw(RuntimeError("no connection")))
            assert "not_confirmed" in t.client.push()
    trash.restore_entry(t.admin, t.own)
    asked = [t.own] if here == "accepted_not_pulled" else []
    assert [c["id"] for c in t.client.push()["conflicts"]] == asked
    assert _value(t.admin, t.own) == "typed"
    for item in asked:
        t.client.resolve_conflict(item, "local")
        assert t.client.push()["conflicts"] == []
    assert _unsent(t.admin) == set()
    t.second_client.pull()
    assert _value(t.second, t.own) == _value(t.admin, t.own) == "typed"


def test_moved_and_then_deleted_it_is_deleted_where_the_server_has_it(team, requests):  # noqa: F811
    """Out of my own folder into the one Bob and Carol read, then deleted: they get nothing of it."""
    t = team
    before = _held(t.admin, t.url, t.own)
    t.admin.update_entry(t.own, fields=_typed("typed, moved and deleted"))
    t.admin.move_entry(t.own, t.ops)
    t.admin.delete_entry(t.own)
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    ops = t.key(t.admin, t.ops)[1]
    assert not [o["id"] for o in requests if o["id"] == t.own and (o["parent_ref"] == t.ops or _opened(o, ops))]
    now = _held(t.admin, t.url, t.own)
    assert (now["parent_ref"], _payload(now), bool(now["is_deleted"])) == (t.mine, _payload(before), True)
    t.bobs.pull()
    assert "own" not in {e["name"] for n in t.bob.list_nodes() for e in t.bob.list_entries(n["id"])}
    trash.restore_entry(t.admin, t.own)
    assert _value(t.admin, t.own) == "typed, moved and deleted"


def test_taken_out_of_the_trash_typed_in_and_deleted_again_it_carries_the_delete_the_server_has(team, requests):  # noqa: F811
    t = team
    t.admin.delete_entry(t.own)
    assert t.client.push()["conflicts"] == []
    before = _held(t.admin, t.url, t.own)
    trash.restore_entry(t.admin, t.own)
    t.admin.update_entry(t.own, fields=_typed("typed, then deleted again"))
    t.admin.delete_entry(t.own)
    requests.clear()
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    [delete] = _sent(requests, t.own)
    assert delete["is_deleted"] and _payload(delete) == _payload(before)
    trash.restore_entry(t.admin, t.own)
    assert _value(t.admin, t.own) == "typed, then deleted again"


def _deleted_by(t, db, item, signer, signer_id, number):
    """The server has a delete of ``item`` with the text it had, signed by somebody who may only read there."""
    row, counter = _server_object(db, item), db._storage["commit_counter"][0]
    signature = signer.keypair.to_nacl_signing_key().sign(key_vouchers.signed_message(
        item, "entry", row["parent_ref"], None, 1, number, row["payload_hash"])).signature
    row.update(version=number, is_deleted=1, commit_seq=counter["next_seq"], signature_user_id=signer_id,
               client_signature=signature if isinstance(row["client_signature"], (bytes, bytearray)) else signature.hex())
    counter["next_seq"] += 1


@pytest.mark.parametrize("pulled_first", [True, False])
@pytest.mark.parametrize("carols", ["delete", "text"])
def test_over_a_copy_the_log_does_not_take_a_delete_carries_the_text_it_was_made_on(
        team, server, requests, carols, pulled_first):  # noqa: F811
    """A delete of Carol, who only reads there, has the bytes and the number of
    mine, so the server says "already there" and means hers, which every device
    refuses. A text of hers it names as a conflict."""
    t = team
    before = _held(t.admin, t.url, t.x)
    if carols == "delete":
        _deleted_by(t, server[1], t.x, t.carol, t.carol_id, 3)  # the number mine gets below
    else:
        key_id, key = t.key(t.admin, t.ops)
        _forge(server[1], t.carol, t.carol_id, dict(_server_object(server[1], t.x)), key, key, key_id, t.ops)
    if pulled_first:
        t.client.pull()
        assert t.x in t.admin.db.get_meta_json(REFUSED_COPIES_META) and "x" in _live(t.admin, t.ops)
    t.admin.update_entry(t.x, fields=_typed("typed, then deleted"))
    t.admin.delete_entry(t.x)
    requests.clear()
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    now = _held(t.admin, t.url, t.x)
    assert (now["version"], bool(now["is_deleted"]), now["signature_user_id"]) == (
        4 if carols == "delete" else 3, True, t.admin.db.get_meta("user_id"))
    assert {_payload(delete) for delete in _sent(requests, t.x)} == {_payload(before)}
    t.bobs.pull()
    assert "x" not in _live(t.bob, t.ops)
    trash.restore_entry(t.admin, t.x)
    assert _value(t.admin, t.x) == "typed, then deleted"


def test_no_number_goes_out_twice_with_another_text(team, requests, monkeypatch):  # noqa: F811
    """Bob's delete was sent and nobody knows whether it arrived. Then Ops gets
    a new key: his delete is made on that copy now, and carries it."""
    from sezam.vault import revocation

    t, request = team, team.bobs._request
    t.bob.update_entry(t.x, fields=_typed("typed, then deleted"))
    t.bob.delete_entry(t.x)

    def lost(method, path, *args, **kwargs):
        if (method, path) == ("POST", "/api/sync"):
            raise RuntimeError("no connection")
        return request(method, path, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(t.bobs, "_request", lost)
        with pytest.raises(RuntimeError, match="no connection"):
            t.bobs.push()
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    before = _held(t.admin, t.url, t.x)
    t.bobs.pull()
    assert t.bobs.push()["conflicts"] == [] and _unsent(t.bob) == set()
    first, *_, last = _sent(requests, t.x)
    assert _payload(last) == _payload(before) != _payload(first)
    assert (first["version"], last["version"]) == (3, 4)


def test_a_delete_waits_for_no_key(team, requests):  # noqa: F811
    """Bob typed in x and deleted it; Ops has a new key since, which is not here."""
    from sezam.vault import revocation

    t = team
    t.bob.update_entry(t.x, fields=_typed("typed, then deleted"))
    t.bob.delete_entry(t.x)
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    t.bobs.pull()
    _without_key(t.bob, t.key(t.admin, t.ops)[0])
    before = _held(t.admin, t.url, t.x)
    requests.clear()
    result = t.bobs.push()
    assert result["conflicts"] == [] and "reseal_waits" not in result and _unsent(t.bob) == set()
    [delete] = _sent(requests, t.x)
    assert _payload(delete) == _payload(before)
    t.client.pull()
    assert "x" not in _live(t.admin, t.ops)


def test_a_waiting_re_key_sends_the_deletes_it_names_as_it_sealed_them(team):  # noqa: F811
    """As before, until a removal is one request (package 3.3)."""
    t = team
    t.admin.update_entry(t.own, fields=_typed("typed, then deleted"))
    t.admin.delete_entry(t.own)
    with oplock.exclusive(t.admin.db.path):
        pending_states.set_rekey_batch(t.admin.db, {"object_ids": [t.own]})
    row = _row(t.admin, t.own)
    [delete] = [o for o in t.client._collect_dirty_objects() if o["id"] == t.own]
    assert _payload(delete) == row_payload(row["encrypted_meta"], row["encrypted_data"])


def test_what_never_left_the_device_is_not_sent_when_it_is_deleted(team, requests):  # noqa: F811
    t = team
    new = t.admin.create_entry(t.mine, "new", _typed("typed, never sent"))
    folder = t.admin.create_node("New folder", parent_id=t.mine)
    inside = t.admin.create_entry(folder, "inside", _typed("in the new folder"))
    kept_folder = t.admin.create_entry(t.sub, "below ops", _typed("below ops"))
    t.admin.delete_node(folder)
    assert _unsent(t.admin) == {new, kept_folder}  # at once, not only with the next push
    t.admin.delete_entry(new)
    t.admin.delete_entry(kept_folder)
    assert _unsent(t.admin) == set()
    t.client.push()
    assert requests == [] and all(_held(t.second, t.url, i) is None for i in (new, folder, inside, kept_folder))
    t.client.pull()

    assert {i["name"] for i in trash.list_trash(t.admin)} == {"new", "New folder", "below ops"}
    trash.restore_entry(t.admin, new)
    trash.restore_node(t.admin, folder)
    assert (_value(t.admin, new), _value(t.admin, inside)) == ("typed, never sent", "in the new folder")
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    t.second_client.pull()
    assert (_value(t.second, new), _value(t.second, inside)) == ("typed, never sent", "in the new folder")


def test_never_sent_and_named_by_a_waiting_new_key_its_delete_goes_with_that_key(team, requests):  # noqa: F811
    """That request is one unit and names every object in it (until package 3.3)."""
    t = team
    new = t.admin.create_entry(t.ops, "new", _typed("typed, never sent"))
    with pytest.MonkeyPatch.context() as patch:
        lose_the_new_key(patch)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(t.admin, t.client, t.carol_id)
    assert new in pending_states.rekey_batch(t.admin.db)["object_ids"]
    t.admin.delete_entry(new)
    requests.clear()
    result = t.client.push()
    assert [o["is_deleted"] for o in _sent(requests, new)] == [True]
    assert result["conflicts"] == [] and _unsent(t.admin) == set() and not pending_states.rekey_batch(t.admin.db)
    assert t.client.get_pull_conflicts() == [] and [i["name"] for i in trash.list_trash(t.admin)] == ["new"]


def test_sent_once_and_never_seen_again_it_is_deleted_on_the_server_too(team, requests, monkeypatch):  # noqa: F811
    """No copy it was made on: the delete goes out like an edit, above what was sent."""
    t = team
    new = t.admin.create_entry(t.mine, "new", _typed("typed"))
    with monkeypatch.context() as m:
        m.setattr(t.client, "pull", lambda: (_ for _ in ()).throw(RuntimeError("no connection")))
        t.client.push()
    t.admin.delete_entry(new)
    assert _unsent(t.admin) == {new}
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    now = _held(t.admin, t.url, new)
    assert now["is_deleted"] and now["version"] == 2
    trash.restore_entry(t.admin, new)
    assert t.client.push()["conflicts"] == [] and _value(t.admin, new) == "typed"


def test_my_delete_kept_over_a_colleagues_text_leaves_his_text_in_the_trash(team, requests):  # noqa: F811
    t = team
    t.second.update_entry(t.own, fields=_typed("the other devices text"))
    assert t.second_client.push()["conflicts"] == []
    t.admin.update_entry(t.own, fields=_typed("typed, then deleted"))
    t.admin.delete_entry(t.own)
    assert [c["id"] for c in t.client.push()["conflicts"]] == [t.own]
    theirs = _held(t.second, t.url, t.own)
    t.client.resolve_conflict(t.own, "local")
    requests.clear()
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    [delete] = _sent(requests, t.own)
    assert delete["version"] > theirs["version"] and _payload(delete) == _payload(theirs)
    t.second_client.pull()
    trash.restore_entry(t.second, t.own)
    assert _value(t.second, t.own) == "the other devices text"
    trash.restore_entry(t.admin, t.own)
    assert _value(t.admin, t.own) == "typed, then deleted"


def test_a_colleagues_delete_in_place_of_mine_keeps_what_was_typed(team, requests):  # noqa: F811
    t = team
    t.second.delete_entry(t.own)
    assert t.second_client.push()["conflicts"] == []
    t.admin.update_entry(t.own, fields=_typed("typed, then deleted"))
    t.admin.delete_entry(t.own)
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    trash.restore_entry(t.admin, t.own)
    kept = [_value(t.admin, t.own)] + [
        trash.read_history(t.admin, t.own, one["id"])[0]["value"] for one in trash.list_history(t.admin, t.own)]
    assert "typed, then deleted" in kept


@pytest.mark.parametrize("typed", [{"name": "typed name"}, {"tags": ["typed"]}, {"name": "typed name", "tags": ["typed"]}],
                         ids=lambda typed: " and ".join(typed))
def test_a_colleagues_delete_in_place_of_mine_keeps_the_name_and_the_tags_i_had_typed(team, monkeypatch, typed):  # noqa: F811
    """Decided on 29 December: kept among the older versions like the fields, without a question."""
    t = team
    before = t.admin.read_entry(t.own)["name"]
    t.admin.update_entry(t.own, fields=_typed("v2"))
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.second.delete_entry(t.own)
    assert t.second_client.push()["conflicts"] == []
    t.admin.update_entry(t.own, **typed)
    t.admin.delete_entry(t.own)
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()

    trash.restore_entry(t.admin, t.own)
    [kept] = [h["id"] for h in trash.list_history(t.admin, t.own) if trash.read_history_name(t.admin, t.own, h["id"])]
    path, name, tags = f"Mine/{before}", typed.get("name", before), typed.get("tags") or []
    with monkeypatch.context() as patch:
        patch.setattr(cli, "_open_vault", lambda *a, **k: t.admin)
        patch.setattr(cli, "_unlock_vault", lambda *a, **k: None)
        patch.setattr(t.admin, "lock", lambda: None)
        said = CliRunner().invoke(cli.main, ["history", path, "--show", kept]).output.splitlines()
        assert CliRunner().invoke(cli.main, ["history", path, "--restore", kept]).exit_code == 0
    assert said[:2] == [f"  Name: {name}", f"  Tags: {', '.join(tags) or '-'}"]
    now = t.admin.read_entry(t.own)
    assert (now["name"], now["tags"], _value(t.admin, t.own)) == (name, tags, "v2")


def test_a_delete_that_arrived_is_in_the_lists_of_a_new_identity(team):  # noqa: F811
    """What this device holds verified is named by the hash the server has."""
    t = team
    t.admin.update_entry(t.own, fields=_typed("typed, then deleted"))
    t.admin.delete_entry(t.own)
    assert t.client.push()["conflicts"] == []
    row = _row(t.admin, t.own)
    assert row["is_deleted"] and not outbox.has_write(t.admin.db, t.own)
    assert (t.own, row["version"]) in {(i, v) for i, v, _digest in t.client._held_entries()}
