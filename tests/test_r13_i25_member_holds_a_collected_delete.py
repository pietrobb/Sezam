"""R13 i25 (left open by i19): a member's desktop has a shared folder the admin
deleted, and waits for that delete for good.

A deletes the folder, B rotates the identity, the server loses its database and
A, behind the rotation, reseeds it: the member's desktop holds back what A
signed with the retired key, the delete too. The server collects the delete
(tombstone GC) before B's rotation arrives, so nobody sends it again. That the
server's list lacks the folder proves no delete (R12-N1), so the desktop keeps
the folder and the wait, and the user has to end it.

'sezam status' said that the delete comes in once B syncs, long after B had,
and that the folder is to be deleted here, which a member may not do. It now
says what is true and names the full resync. Against the real server: what the
user is told, that following it ends the wait, that nothing of theirs is lost,
and that they end with what the others show. Then the state machine's settle:
it takes that way out for exactly this case and reports every other wait.
"""

from __future__ import annotations

import copy
import dataclasses
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

import tests.test_sync_state_machine as sm
from sezam import cli
from sezam.vault import pending_states
from sezam.vault.crud import Vault
from sezam.vault.sync_client import SyncClient
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_r13_i19_held_delete_the_server_collected import _held, _waiting, machine  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import _pw
from tests.test_sync_state_machine import PASSWORD, _live, _Scripted, loopback_server, snapshot  # noqa: F401

WAIT = "held_for_retired_key"
KEPT = "not_in_servers_full_list"
COMES = "They come in on the next pull after that account syncs"
GONE = "No pull brings {} of them in"
WAY_OUT = "'sezam push', then 'sezam pull --full-resync'"


def _told(vault, key=WAIT):
    return next(s for s in pending_states.pending_states(vault) if s.key == key)


def _by_the_member(story, change):
    """A change on the member's desktop, noted by the machine as its own rules do."""
    before = story.machine._member_snap(story.member)
    made = change(story.vault)
    story.machine._record_local_change(story.member.name, before, story.machine._member_snap(story.member))
    return made


def _story(machine, delete="folder", access="read", rotation_sent=True, collected=True):  # noqa: F811
    """The member holds back the delete of the shared folder, or of one item
    in it; their own entry is on the server."""
    (user_id, member), = machine.members.items()
    top = machine._folders("A")[0]
    machine._grant("A", user_id, top, access)
    machine._member_sync(user_id)
    story = SimpleNamespace(machine=machine, user_id=user_id, member=member, vault=member.vault, top=top)
    story.own = _by_the_member(story, lambda v: v.create_entry(
        v.db.get_meta("root_node_id"), "own", _pw("of the member")))
    machine._member_sync(user_id)
    machine.track_member_keys()  # an invariant: Hypothesis runs it, a script does not
    if delete == "folder":
        machine.delete_folder(_Scripted(device="A", folder=top))
    else:
        entry = next(e for e, (_, _, parent) in _live(snapshot(machine.devices["A"].vault)).items()
                     if parent == top and e in machine._entries("A"))
        machine.delete_entry(_Scripted(device="A", entry=entry))
    machine.rotate_identity(_Scripted(device="B"), None)
    machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="A"))
    machine._member_sync(user_id)
    story.deletes = {i for i, o in _held(story.vault).items() if o["is_deleted"]}
    story.rows = [copy.deepcopy(o) for o in machine.db._storage["vault_objects"] if o["id"] in story.deletes]
    if collected:
        machine.gc_tombstones()
        machine._member_sync(user_id)
    if rotation_sent:
        machine._push("B")
        for _ in range(2):
            machine._member_sync(user_id)
    machine.track_member_keys()
    assert story.deletes and story.deletes <= set(_held(story.vault)), machine._trace()
    assert all(machine._has_live(story.vault, i) for i in story.deletes), machine._trace()
    return story


@pytest.mark.parametrize(("delete", "access"), [("folder", "write"), ("item", "read")])
def test_the_user_is_told_the_way_out_and_it_works(machine, monkeypatch, delete, access):  # noqa: F811
    story = _story(machine, delete, access)
    vault, deletes = story.vault, story.deletes
    held, kept = _told(vault), _told(vault, KEPT)
    assert set(_held(vault)) == deletes and COMES not in held.resolve
    assert GONE.format(len(deletes)) in held.resolve and WAY_OUT in held.resolve
    # A member may not delete here what another account made.
    first = story.top if delete == "folder" else next(iter(deletes))
    with pytest.raises(RuntimeError, match="Read-only|no write access"):
        (vault.delete_node if delete == "folder" else vault.delete_entry)(first)
    assert "where this account may not" in kept.resolve and "'sezam pull --full-resync'" in kept.resolve

    # Unsent work of theirs: in their own folder, and in the folder that is gone.
    late = _by_the_member(story, lambda v: v.create_entry(
        v.db.get_meta("root_node_id"), "late", _pw("written later")))
    there = _by_the_member(story, lambda v: v.create_entry(
        story.top, "there", _pw("in the folder"))) if access == "write" else None

    _cli_env(vault.db.path.parent, monkeypatch)

    def run(*args):
        result = CliRunner().invoke(cli.main, list(args), input=f"{PASSWORD}\n{PASSWORD}\n")
        assert result.exception is None or isinstance(result.exception, SystemExit), result.output
        return result.output

    assert GONE.format(len(deletes)) in run("status")
    run("push")
    assert late in {o["id"] for o in machine.db._storage["vault_objects"]}
    done = run("pull", "--full-resync", "--yes")
    [saved] = vault.db.path.parent.glob("*-unsent-before-full-resync.db")
    assert str(saved) in done, done
    machine._exported_by_full_resync(story.member.name)
    machine._member_sync(story.user_id)
    machine._pull("A")

    assert not _held(vault) and not {WAIT, KEPT, "writes_refused", "unpushed"} & _waiting(vault), _waiting(vault)
    assert WAIT not in run("status") and "held back" not in run("status")
    mine = {story.own, late}
    shown, others = machine._member_snap(story.member), _live(snapshot(machine.devices["A"].vault))
    assert {i: s for i, s in _live(shown).items() if i not in mine} == {i: s for i, s in others.items() if i in shown}
    assert not deletes & _live(shown).keys() and (delete == "folder") is not machine._has_live(vault, story.top)
    assert [vault.get_field_value(i, "password") for i in (story.own, late)] == ["of the member", "written later"]
    # What was taken out is in the copy, the entry nobody else has too.
    (saved.parent / "saved").mkdir()
    saved.rename(saved.parent / "saved" / "sezam.db")
    old = Vault(saved.parent / "saved")
    old.unlock(PASSWORD)
    try:
        assert all(machine._has_live(old, i) for i in deletes)
        assert there is None or old.get_field_value(there, "password") == "in the folder"
    finally:
        old.lock()


def test_drop_held_ends_the_wait_and_keeps_the_folder(machine):  # noqa: F811
    story = _story(machine)
    assert machine._new_client(story.vault).drop_retired_key_holds() == len(story.deletes)
    machine._member_sync(story.user_id)
    assert WAIT not in _waiting(story.vault) and KEPT in _waiting(story.vault)
    assert all(machine._has_live(story.vault, i) for i in story.deletes)


def test_what_still_comes_in_is_told_apart(machine):  # noqa: F811
    """Before B's rotation arrives: the held audit record comes in with it,
    and the way out taken already then ends the wait for the deletes only."""
    story = _story(machine, rotation_sent=False)
    others = len(_held(story.vault)) - len(story.deletes)
    told = _told(story.vault).resolve
    assert others and COMES in told and GONE.format(len(story.deletes)) in told
    assert not machine._held_deletes_the_server_collected(story.user_id)
    machine._new_client(story.vault).full_resync(confirmed=True)
    machine._exported_by_full_resync(story.member.name)
    machine._member_sync(story.user_id)
    left = _held(story.vault)
    assert left and not [i for i in story.deletes if i in left or machine._has_live(story.vault, i)]
    assert COMES in _told(story.vault).resolve and "No pull brings" not in _told(story.vault).resolve
    machine._push("B")
    for _ in range(2):
        machine._member_sync(story.user_id)
    assert not _held(story.vault) and not {WAIT, KEPT} & _waiting(story.vault)
    assert story.vault.get_field_value(story.own, "password") == "of the member"


def test_a_delete_the_server_still_has_comes_in(machine):  # noqa: F811
    story = _story(machine, rotation_sent=False, collected=False)
    told = _told(story.vault).resolve
    assert COMES in told and "No pull brings" not in told
    machine._push("B")
    for _ in range(2):
        machine._member_sync(story.user_id)
    assert not _held(story.vault) and not any(machine._has_live(story.vault, i) for i in story.deletes)


# The settle's own step (_end_the_wait_for_collected_deletes).


@pytest.fixture
def waiting(machine, monkeypatch):  # noqa: F811
    events = []
    monkeypatch.setattr(sm, "coverage_event", events.append)
    story = _story(machine)
    assert machine._held_deletes_the_server_collected(story.user_id) == story.deletes == set(_held(story.vault))
    story.events = events
    yield story
    machine.devices.clear()  # every test settles by itself


def test_the_settle_takes_the_named_way_out(waiting):
    machine, vault = waiting.machine, waiting.vault  # noqa: F811
    machine._settle(lambda _obj: "server")
    assert "the settle ends a member's wait for deletes the server collected" in waiting.events
    assert not _held(vault) and not {WAIT, KEPT} & _waiting(vault)
    shown = _live(machine._member_snap(waiting.member))
    assert shown.keys() - {waiting.own} == _live(snapshot(machine.devices["A"].vault)).keys()
    assert vault.get_field_value(waiting.own, "password") == "of the member"


def _signed_as_a_change(story, obj: str) -> dict:
    """The held copy of ``obj`` as a change, signed by A's retired key."""
    signer = story.machine.devices["A"].vault.keypair  # A has not taken the new keys over yet
    held = dict(_held(story.vault)[obj], is_deleted=0)
    client = story.machine._new_client(story.vault)
    field = "signature" if held.get("signature") else "client_signature"
    held[field] = signer.to_nacl_signing_key().sign(client._build_signature_payload(
        id=obj, object_type=held["object_type"], parent_ref=held.get("parent_ref"),
        target_user_id=held.get("target_user_id"), is_deleted=0, version=held["version"],
        payload_hash=held["payload_hash"])).signature.hex()
    assert client._signed_by(held, bytes(signer.signing_pk))
    return held


def _set_held(story, held: dict) -> None:
    story.vault.db.set_meta_json(pending_states.RETIRED_KEY_HELD_META, held)


OTHER = ["a held change", "a held change among the deletes", "the server has a delete again",
         "the server's log retired no key", "the desktop does not have the item"]


@pytest.mark.parametrize("other", OTHER)
def test_any_other_wait_is_reported(waiting, monkeypatch, other):
    machine, vault, held = waiting.machine, waiting.vault, _held(waiting.vault)  # noqa: F811
    if other.startswith("a held change"):
        change = _signed_as_a_change(waiting, waiting.top)
        _set_held(waiting, {**(held if "among" in other else {}), waiting.top: change})
    elif other == "the server has a delete again":
        machine.db._storage["vault_objects"].append(next(r for r in waiting.rows if r["id"] == waiting.top))
    elif other == "the server's log retired no key":
        records = machine._server_log()
        kept = next(n for n, r in enumerate(records) if '"member.keys"' in r["body"])  # B's rotation
        monkeypatch.setattr(machine, "_server_log", lambda: records[:kept])
    else:
        vault.db.execute("UPDATE nodes SET is_deleted = 1 WHERE id = ?", (waiting.top,))
    assert not machine._held_deletes_the_server_collected(waiting.user_id)
    monkeypatch.setattr(SyncClient, "full_resync", lambda *_a, **_k: pytest.fail("the way out was taken"))
    with pytest.raises(AssertionError, match=f"m6's desktop keeps waiting: .*{WAIT}"):
        machine._check_member_desktops()


def test_a_copy_no_retired_key_signed_is_not_one(waiting):
    held = _held(waiting.vault)
    copy_ = held[waiting.top]
    field = "signature" if copy_.get("signature") else "client_signature"
    copy_[field] = "00" * 64
    _set_held(waiting, held)
    assert not waiting.machine._held_deletes_the_server_collected(waiting.user_id)


def test_a_held_change_the_list_lacks_is_not_called_a_delete(waiting):
    _set_held(waiting, {waiting.top: _signed_as_a_change(waiting, waiting.top)})
    assert waiting.top in pending_states.still_not_served(waiting.vault.db)
    told = _told(waiting.vault).resolve
    assert COMES in told and "No pull brings" not in told


def test_a_user_not_told_the_way_out_is_reported(waiting, monkeypatch):
    real = sm.pending_states
    monkeypatch.setattr(sm, "pending_states", lambda vault: [
        s if s.key != WAIT else dataclasses.replace(s, resolve=f"{COMES} the device that changed its key.")
        for s in real(vault)])
    with pytest.raises(AssertionError, match="is not told what to do"):
        waiting.machine._check_member_desktops()


def test_a_way_out_that_leaves_the_folder_is_reported(waiting, monkeypatch):
    monkeypatch.setattr(SyncClient, "full_resync", lambda self, **_k: self.drop_retired_key_holds())
    with pytest.raises(AssertionError, match="still shows .* after the full resync"):
        waiting.machine._check_member_desktops()


# Review 1 B1: the full resync ends every other fault of that desktop too, so
# the settle judges those before it takes the way out.


@pytest.mark.parametrize("fault", ["a copy held for a key change is never let go", "a pull leaves out an envelope"])
def test_another_fault_of_the_desktop_is_not_ended_with_it(machine, monkeypatch, fault):  # noqa: F811
    monkeypatch.setattr(sm, "coverage_event", lambda _name: None)
    (user_id, member), = machine.members.items()
    a, path = machine.devices["A"].vault, str(member.vault.db.path)
    before = snapshot(a)
    stays = a.create_node("STAYS")
    machine._record_local_change("A", before, snapshot(a))
    machine._push("A")
    machine._pull("B")
    dek = a.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (stays,))["dek_id"]
    db = type(member.vault.db)
    pull, order, set_json, pulling = SyncClient.pull, SyncClient._order_pulled_objects, db.set_meta_json, []

    def noted(self, *args, **kwargs):
        pulling.append(str(self._db.path) == path)
        try:
            return pull(self, *args, **kwargs)
        finally:
            pulling.pop()

    def never_let_go(self, key, value):
        if key == pending_states.KEY_CHANGE_HELD_META and pulling and pulling[-1]:
            value = {**(self.get_meta_json(key) or {}), **value}
        return set_json(self, key, value)

    def without_the_envelope(objects):
        return [o for o in order(objects) if not (pulling and pulling[-1] and o["object_type"] == "envelope"
                                                  and o.get("parent_ref") == dek)]

    monkeypatch.setattr(SyncClient, "pull", noted)
    if "key change" in fault:
        monkeypatch.setattr(db, "set_meta_json", never_let_go)
    else:
        monkeypatch.setattr(SyncClient, "_order_pulled_objects", staticmethod(without_the_envelope))
    machine._grant("A", user_id, stays, "read")
    machine._member_sync(user_id)
    _story(machine)
    expected = "keeps waiting: .*held_for_key_change" if "key change" in fault else "holds no envelope of key"
    with pytest.raises(AssertionError, match=expected):
        machine._settle(lambda _obj: "server")
    machine.devices.clear()


def test_an_item_of_theirs_the_desktop_lost_is_not_brought_back_unseen(waiting):
    """The server has the member's own entry, the desktop no longer does."""
    waiting.vault.db.execute("DELETE FROM entries WHERE id = ?", (waiting.own,))
    with pytest.raises(AssertionError, match=f"{waiting.own} .* written on m6 is gone everywhere"):
        waiting.machine._settle(lambda _obj: "server")
