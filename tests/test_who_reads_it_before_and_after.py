"""Who can read a folder or item before and after this desktop seals it again
(recheck of package 3.2). Two rules:

- only a move the person makes gives something new readers, and then everything
  in what he moves goes along;
- a folder that waits, because it is sealed for others than who reads the
  folder it is in, stays as it is with everything in it, whatever is moved
  above it, by him, by his other devices or by the server.

``PLACES`` names every function that seals an existing folder or item again. The
second test drives the moves among them over a private folder in a shared one.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from sezam.vault import revocation, trash
from sezam.vault.reseal_plan import confirmed_team
from tests.test_integration_client_server import _client, _share_with_logged_member, server  # noqa: F401
from tests.test_only_a_pull_ends_an_unsent_edit import _no_pull
from tests.test_only_the_sender_gives_the_key import _typed, _unsent, requests, team  # noqa: F401
from tests.test_typed_text_stays_in_its_area import TEXT, readers, shown

SAME = "the same people"
FEWER = "the same people without somebody the owner took out"
MOVED = "who reads the folder he moves it into: he chose that folder"
ME = "me alone"
PLACES = {
    # What the person does.
    "crud.update_entry": (SAME, "a change in place"),
    "crud.rename_node": (SAME, "a change in place"),
    "crud.move_entry": (MOVED, "the item he moves"),
    "crud.move_node": (MOVED, "the folder he moves with everything in it; what waits in it only when the move "
                              "takes it to another shared folder, or when he moves the waiting folder itself"),
    "crud._rekey_rows": (FEWER, "somebody is removed from the folder"),
    "trash._resealed_entry": (SAME, "back from the trash, in place"),
    "trash._resealed_node": (SAME, "back from the trash, in place"),
    "personal_root.make_prejoin_root_personal": (ME, "a member's own tree when he joins a team"),
    # What the program does by itself.
    "sync_send._made_ready": (SAME, "the sender: the key that shared folder has now; for others it waits"),
    "personal_root.reseal_moved_subtree": (SAME, "what lies in a folder that got another key, without what waits; "
                                                 "called for a move of the person's it does what move_node says"),
    "personal_root.follow_pulled_move": (SAME, "another device moved the folder: what its new readers could not "
                                               "read before goes home instead, and what waits stays"),
    "personal_root._fold_key": (ME, "one key for my own tree"),
    "misplaced.put_home": (SAME, "back into the folder its key is of"),
    "misplaced.take_strays_along": (MOVED, "what lies in the folder he moves under the key of another shared folder"),
    "misplaced.undo_foreign_move": (ME, "my own folder back where it was"),
    "misplaced._under_the_queued_change": (SAME, "a colleague's newer text under my move, under the key it lies under"),
    "move_back.move_back_refused": (SAME, "a move the server refused, back to where the server has the folder"),
    "bring_home._sealed_home": (FEWER, "back into the folder its key is of, under the key that folder has now"),
    "team_folders_home.bring_team_folders_home": (ME, "the name of a shared folder, below the admin's own root"),
    "team_folders_home.bring_removed_members_folders_home": (ME, "the same after the owner of the tree left"),
    "sync_rekey._reseal_under_successors": (FEWER, "the key the same folder has now"),
    "sync_rekey._rebase_pending_rekey": (FEWER, "what a waiting re-key names, over a newer copy (until 3.3)"),
    "sync_pull._rebase_local": (FEWER, "'keep mine': the key the same folder has now"),
    "sync_state._revive_round": (SAME, "a deleted folder with unsent work in it, under the same key"),
    "sync_held_edits._restore_held_edits": (SAME, "an edit a re-key held, back under the folder's key (until 3.3)"),
    "rekey_trash.trash_below_deleted_folder": (SAME, "deleted with its folder (until 3.3)"),
    "rekey_abandon.abandon_pending_rekey": (SAME, "a re-key is given up: under the key of before (until 3.3)"),
    "rekey_net.named_by_id": (SAME, "a name nobody here can open becomes the folder's id"),
}
# Makes something new, or a copy that stays on this device (history, a check of the sync state).
NEW = {
    "crud.create", "crud.create_node", "crud.create_entry", "crud.create_personal_folder", "crud.new_org_recovery",
    "crud._org_recovery_wrap", "crud._create_history_snapshot", "personal_root.new_pristine_root",
    "personal_root._resealer",  # used by the ones named above
    "sync_held_edits._archive_held_edit", "sync_org_recovery.adopt_logged_org_recovery", "audit._append",
    "sync_state._save_sync_checkpoint", "sync_rekey._reseal_team_rekey",
}


def test_every_place_that_seals_something_again_says_who_reads_it():
    """A new one goes into PLACES with who reads it after, and why that is what the person asked for."""
    found = set()

    def walk(node, function, module):
        for child in ast.iter_child_nodes(node):
            inside = function or (child.name if isinstance(child, ast.FunctionDef) else None)
            if isinstance(child, ast.Call) and getattr(child.func, "attr", getattr(child.func, "id", None)) in ("encrypt", "_resealer"):
                found.add(f"{module}.{function}")
            walk(child, inside, module)

    for path in Path(revocation.__file__).parent.glob("*.py"):
        walk(ast.parse(path.read_text()), None, path.stem)
    assert found == PLACES.keys() | NEW


@pytest.mark.parametrize("own_key", [True, False], ids=["own key", "no own key"])
@pytest.mark.parametrize("last", ["to where they are", "home", "Sub to another shared folder", "Carol leaves"])
def test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it(  # noqa: F811
        team, requests, caplog, last, own_key):
    """``put``: my private folder, which I put into Sub before I knew that Sub is Ops's. ``made``: a new one, in a
    folder of mine my other desktop moved into Ops meanwhile. Bob and Carol read Ops, Carol reads Fin."""
    t = team
    box, theirs = t.admin.create_node("Box", parent_id=t.mine), t.admin.create_node("Theirs", parent_id=t.mine)
    put = t.admin.create_node("Put", parent_id=t.mine, create_dek=own_key)
    below = t.admin.create_node("Below", parent_id=put, create_dek=own_key)
    texts = {t.admin.create_entry(folder, "sent before", _typed(TEXT)): folder for folder in (put, below)}
    taken_out = t.admin.create_node("Taken out", parent_id=t.ops)
    deep, group = t.admin.create_node("Deep", parent_id=t.ops), t.admin.create_node("Group")
    fin = t.admin.create_node("Fin")
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.carol_id, fin, "read")
    carols = _client(t.carol, t.url)
    t.second_client.pull(), carols.pull()
    requests.clear()

    t.second.move_node(box, t.sub)
    t.second.move_node(theirs, t.sub)
    assert t.second_client.push()["conflicts"] == []
    made = t.admin.create_node("Made", parent_id=theirs, create_dek=own_key)
    texts[t.admin.create_entry(made, "never sent", _typed(TEXT))] = made
    t.admin.move_node(t.sub, box)  # crossed: it goes back
    t.admin.move_node(put, t.sub)

    def moved_by_the_other_desktop(folder, into):
        t.second_client.pull()
        t.second.move_node(folder, into)
        assert t.second_client.push()["conflicts"] == []

    def typed_in_both():
        for outer in (put, made):  # and in a new folder in each
            for folder in (outer, t.admin.create_node("Inner", parent_id=outer)):
                texts[t.admin.create_entry(folder, "typed there", _typed(TEXT))] = folder
        t.admin.rename_node(put, "Put, renamed"), t.admin.rename_node(t.sub, "Sub, renamed")
        for more in (t.admin.create_node("More", parent_id=t.mine, create_dek=own_key), taken_out):
            t.admin.move_node(more, put)
            texts[t.admin.create_entry(more, "typed there", _typed(TEXT))] = more

    def deleted_and_restored(folder, while_it_is_in_the_trash):
        t.admin.delete_node(folder)
        assert t.client.push()["conflicts"] == []
        while_it_is_in_the_trash()
        trash.restore_node(t.admin, folder)

    def nobody_got_anything(after):
        said = t.client.push()
        assert readers(requests, bob=t.bob, carol=t.carol) == [], after
        assert said["conflicts"] == [] and {put, made} <= said["reseal_waits"].keys(), after
        assert {shown(t.admin, i) for i in texts} == {TEXT}, after
        assert {i: t.admin.read_entry(i)["node_id"] for i in texts} == texts, after  # item -> the folder it is in
        assert "takes its parent's key" not in caplog.text, after

    for after, do in {
        "the server refused my move of Sub": lambda: None,
        "I typed in both and renamed them": typed_in_both,
        "I moved Sub within Ops": lambda: t.admin.move_node(t.sub, deep),
        "I moved Ops": lambda: t.admin.move_node(t.ops, group),
        "my other desktop moved Sub within Ops": lambda: moved_by_the_other_desktop(t.sub, t.ops),
        "deleted, Sub moved, restored": lambda: deleted_and_restored(put, lambda: t.admin.move_node(t.sub, deep)),
        "Sub deleted and restored": lambda: deleted_and_restored(t.sub, lambda: None),
        "and moved again": lambda: t.admin.move_node(t.sub, t.ops),
    }.items():
        do()
        nobody_got_anything(after)
        texts[t.admin.create_entry(put, f"typed when {after}", _typed(TEXT))] = put

    if last == "Carol leaves":
        revocation.revoke_member(t.admin, t.client, t.carol_id)
        t.bobs.pull()
        return nobody_got_anything(last)
    if last == "Sub to another shared folder":
        t.admin.move_node(t.sub, fin)  # with everything in it
    else:
        for folder, home in ((put, t.mine), (made, t.mine)):
            t.admin.move_node(folder, home if last == "home" else t.admin.read_node(folder)["parent_id"])
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    who = {"home": [], "to where they are": ["bob", "carol"], "Sub to another shared folder": ["carol"]}[last]
    assert readers(requests, bob=t.bob, carol=t.carol) == who
    t.second_client.pull(), t.bobs.pull(), carols.pull()
    carols.pull()  # she had "Taken out" before; what is new in it shows after her next sync
    for name, vault in (("me", t.second), ("bob", t.bob), ("carol", t.carol)):
        assert {shown(vault, i) for i in texts} == {TEXT if name in ["me", *who] else None}, name


def test_a_folder_renamed_here_and_moved_by_my_other_desktop_is_where_that_one_put_it(team, requests):  # noqa: F811
    """I am asked about its new name. The folder is in Ops for everybody: what I type in it now is for who reads Ops."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.mine, create_dek=False)
    inner = t.admin.create_node("Inner", parent_id=box, create_dek=False)
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.second.move_node(box, t.sub)
    assert t.second_client.push()["conflicts"] == []
    t.admin.rename_node(inner, TEXT)
    t.client.pull()
    item = t.admin.create_entry(inner, "item", _typed("typed for Ops"))
    assert [c["id"] for c in t.client.push()["conflicts"]] == [inner]
    t.bobs.pull()
    assert (t.bob.read_node(inner)["name"], shown(t.bob, item)) == ("Inner", "typed for Ops")
    assert readers(requests, bob=t.bob) == []  # the new name


@pytest.mark.parametrize("typed_on", ["my other desktop", "this one, and its answer got lost"])
@pytest.mark.parametrize("last", ["home", "to where it is"])
def test_what_was_typed_in_a_waiting_folder_where_the_server_has_it_arrives(team, monkeypatch, last, typed_on):  # noqa: F811
    """P waits here in Sub; the server has it at home, and my other desktop goes on writing in it there. This desktop
    refused that text by where P is here, and then replaced it by what I typed next, without a word."""
    t = team
    p, box = t.admin.create_node("P", parent_id=t.mine), t.admin.create_node("Box", parent_id=t.mine)
    item = t.admin.create_entry(p, "item", _typed("one"))
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.second.move_node(box, t.sub)
    assert t.second_client.push()["conflicts"] == []
    if typed_on != "my other desktop":
        t.admin.update_entry(item, fields=_typed("two"))
        back = _no_pull(t.client, monkeypatch)
        t.client.push(), back()
    t.admin.move_node(t.sub, box), t.admin.move_node(p, t.sub)
    assert t.client.push()["reseal_waits"].keys() == {p}
    if typed_on == "my other desktop":
        t.second.update_entry(item, fields=_typed("two"))
        assert t.second_client.push()["conflicts"] == []
    t.client.pull()
    assert (shown(t.admin, item), _unsent(t.admin)) == ("two", {p})
    t.admin.move_node(p, t.mine if last == "home" else t.sub)
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    t.second_client.pull(), t.bobs.pull()
    assert (shown(t.second, item), shown(t.bob, item)) == ("two", None if last == "home" else "two")


def test_a_folder_back_from_the_trash_is_known_to_be_where_the_server_has_it(team):  # noqa: F811
    """My other desktop moved it and deleted it there; that this one sent it once from Mine says nothing any more."""
    t = team
    folder, other = t.admin.create_node("Folder", parent_id=t.mine), t.admin.create_node("Other", parent_id=t.mine)
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.second.move_node(folder, other)
    assert t.second_client.push()["conflicts"] == []
    t.second.delete_node(folder)
    assert t.second_client.push()["conflicts"] == []
    t.client.pull()
    trash.restore_node(t.admin, folder)
    assert t.admin.db.fetchone("SELECT base_parent FROM nodes WHERE id = ?", (folder,))["base_parent"] == other
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()


def test_a_move_out_of_another_shared_folder_takes_everything_along(team):  # noqa: F811
    """Also when the folder's name was sealed for the readers of where it goes to; not when it stays with them."""
    from sezam.vault.misplaced import moved_to_others

    t = team
    folder, fin = t.admin.create_node("Folder", parent_id=t.ops), t.admin.create_node("Fin")
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.carol_id, fin, "read")
    log, name_key = confirmed_team(t.admin.db), t.key(t.admin, t.ops)[0]
    assert moved_to_others(t.admin.db, log, folder, fin, name_key) == {folder: t.ops}
    assert moved_to_others(t.admin.db, log, folder, t.sub, name_key) == {}
