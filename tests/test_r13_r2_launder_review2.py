"""R13 r2-launder, review 2: a change in place gives nobody new a secret.

Carol (Ops write, not in Fin) forges Fin's Sub or the admin's own folder Mine
into Ops, the admin's new device signs it, the laptop pulls. Edits and names
were closed before (review 1); these still sealed for Ops's readers (B1, red
on a025c7d, on a real server):

- an item or a folder restored from the trash, and an item that leaves tier 2;
- without any such step, the admin's own trash in Mine: a new desktop's pull
  sealed it again under Ops's key (fold_unlogged_folder_keys).

What is restored or changed keeps the key it had and waits; the message names
the way out, and Carol's removal goes on (a folder restored that way failed
the whole re-key). B2: conditions no test noticed.
"""

from __future__ import annotations

import json

import pytest

from sezam import teamlog
from sezam.vault import misplaced, oplock, pending_states, reseal_plan, revocation, trash
from sezam.vault.team_log_state import local_team_state
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    _client,
    _logged_member,
    _share_with_logged_member,
    server,
)
from tests.test_r13_r2_launder import _forge_folder, _new_desktop, _page, _signed_by_a_new_device, _team
from tests.test_r13_r2_launder_review1 import _push_and_no_pull, _pw, _sealed, _serve, _with_hr
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)


def _header(db, object_id):
    """The key the server's copy is sealed with (an item's: of its name)."""
    row = _server_object(db, object_id)
    return misplaced.header_key(bytes(row["payload"])[4 if row["object_type"] == "entry" else 0:][:200])


def _laundered(db, t, url, tmp_path, folder, device="laptop"):
    """The forged move signed by a new device; the admin acts on the laptop or that device's successor."""
    _forge_folder(db, t, t[folder])
    _signed_by_a_new_device(db, t, url, tmp_path, t[folder])
    vault, client = ((t["laptop"], _client(t["laptop"], url)) if device == "laptop"
                     else _new_desktop(url, tmp_path, "acts"))
    client.pull()
    assert client.push()["conflicts"] == []
    return vault, client


def _waits_and_comes_back(db, t, url, tmp_path, vault, client, folder, item, value, waiting):
    """``item`` is readable here, Bob gets nothing, the message names the way
    out; Carol is removed all the same. Then the admin takes that way."""
    ops = [_key_of(t["laptop"], t["ops"])]
    for step in ("changed", "carol_removed"):
        if step == "carol_removed":
            assert revocation.revoke_member(vault, client, t["carol_id"]) == 1
            ops.append(teamlog.current_key(local_team_state(vault.db), t["ops"]))
            assert ops[0] != ops[1]
        for _ in range(2):
            sent = client.push()
            client.pull()
        assert vault.get_field_value(item, "password") == value
        for object_id in {*waiting, item}:
            assert _header(db, object_id) not in ops, step
        assert _reads(t["bob"], url, item).startswith("<")
        told = [line for warning, line in revocation.push_report(vault, sent) if warning]
        assert len(told) == 1 and "Move it into the folder it belongs to" in told[0], told
        assert all(object_id in told[0] for object_id in waiting), told
        assert all(vault.waits_for_a_move(object_id) for object_id in waiting)
    vault.move_node(t[folder], t["fin"] if folder == "sub" else vault.db.get_meta("root_node_id"))
    assert client.push()["conflicts"] == []
    client.pull()
    assert not any(vault.waits_for_a_move(object_id) for object_id in waiting)
    assert not vault.db.fetchall("SELECT * FROM outbox")
    assert not vault.db.fetchall("SELECT * FROM sync_conflicts")
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, item) == value
    assert (_reads(t["alice"], url, item) == value) is (folder == "sub")
    assert _reads(t["bob"], url, item).startswith("<")


@pytest.mark.parametrize("device", ["laptop", "new_desktop"])
@pytest.mark.parametrize("item,folder,value", [("x", "sub", "v1"), ("s", "mine", "own")])
def test_an_item_restored_from_the_trash_goes_to_no_new_reader(server, tmp_path, item, folder, value, device):  # noqa: F811
    """B1. Red on a025c7d: Bob reads 'v1' and the admin's own 'own'."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    t["laptop"].delete_entry(t[item])
    _client(t["laptop"], url).push()
    vault, client = _laundered(db, t, url, tmp_path, folder, device)
    trash.restore_entry(vault, t[item])
    row = vault.db.fetchone("SELECT dek_id, encrypted_meta FROM entries WHERE id = ?", (t[item],))
    assert row["dek_id"] == misplaced.header_key(row["encrypted_meta"])  # noted with the key it lies under
    _waits_and_comes_back(db, t, url, tmp_path, vault, client, folder, t[item], value, [t[item]])


@pytest.mark.parametrize("folder", ["sub", "mine"])
def test_a_folder_restored_from_the_trash_goes_to_no_new_reader(server, tmp_path, folder):  # noqa: F811
    """B1. Red on a025c7d: Bob reads 'deep'. Neither does Deep's name go under
    Ops's key; restored, it stops no removal."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    lap, client = t["laptop"], _client(t["laptop"], url)
    deep = lap.create_node("Deep", parent_id=t[folder])
    y = lap.create_entry(deep, "y", _pw("deep"))
    client.push()
    lap.delete_node(deep)
    client.push()
    lap, client = _laundered(db, t, url, tmp_path, folder)
    assert trash.restore_node(lap, deep) == 1
    assert lap.read_node(deep)["name"] == "Deep"
    _waits_and_comes_back(db, t, url, tmp_path, lap, client, folder, y, "deep", [deep, y])


def test_an_item_that_leaves_tier_2_goes_to_no_new_reader(server, tmp_path):  # noqa: F811
    """B1. Red on a025c7d: Bob reads the admin's own 'own'. Out of Ops the
    item goes under its folder's key with the next edit."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    t["laptop"].update_entry(t["s"], tier=2)
    _client(t["laptop"], url).push()
    lap, client = _laundered(db, t, url, tmp_path, "mine")
    lap.update_entry(t["s"], tier=1)
    assert lap.read_entry(t["s"])["tier"] == 1
    _waits_and_comes_back(db, t, url, tmp_path, lap, client, "mine", t["s"], "own", [t["s"]])
    lap.update_entry(t["s"], fields=_pw("own2"))
    assert client.push()["conflicts"] == []
    assert _header(db, t["s"]) == _key_of(lap, t["mine"])


@pytest.mark.parametrize("target", ["mine", "hr"])
def test_the_admin_can_still_give_his_restored_item_away(server, tmp_path, target):  # noqa: F811
    """The other way out: a move names the readers. s into the folder it is in
    (Ops's readers), or its folder on to HR, takes it there."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    _with_hr(t, url)
    t["laptop"].delete_entry(t["s"])
    _client(t["laptop"], url).push()
    lap, client = _laundered(db, t, url, tmp_path, "mine")
    trash.restore_entry(lap, t["s"])
    client.push()
    assert _reads(t["bob"], url, t["s"]).startswith("<")
    if target == "mine":
        lap.move_entry(t["s"], t["mine"])
    else:
        lap.move_node(t["mine"], t["hr"])
    assert client.push()["conflicts"] == []
    assert _header(db, t["s"]) == _key_of(lap, t["ops" if target == "mine" else "hr"])
    assert _reads(t["bob"], url, t["s"]) == "own"
    assert not lap.db.fetchall("SELECT * FROM outbox")


def test_a_new_desktop_seals_no_trash_of_the_admins_own_folder_for_ops(server, tmp_path):  # noqa: F811
    """Red on a025c7d: with Mine forged into Ops, the pull of a new desktop
    folded Mine's key, not in the team log, into Ops's and sent the deleted s
    and the deleted folder Q under it. Nobody restored anything."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    lap, client = t["laptop"], _client(t["laptop"], url)
    q = lap.create_node("Q", parent_id=t["mine"])
    client.push()
    lap.delete_entry(t["s"])
    lap.delete_node(q)
    client.push()
    before = {i: (_server_object(db, i)["version"], _header(db, i)) for i in (t["s"], q)}
    _forge_folder(db, t, t["mine"])
    vault, new = _new_desktop(url, tmp_path)
    assert new.push()["conflicts"] == []
    assert _key_of(vault, t["mine"]) == _key_of(lap, t["ops"])
    assert {i: (_server_object(db, i)["version"], _header(db, i)) for i in (t["s"], q)} == before
    client.pull()  # back where it was: the admin's own device undoes a member's move of it
    assert client.push()["conflicts"] == []
    trash.restore_entry(lap, t["s"])
    assert trash.restore_node(lap, q) == 0
    assert client.push()["conflicts"] == []
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, t["s"]) == "own"


def test_what_was_deleted_offline_in_a_folder_shared_meanwhile_comes_back_for_its_readers(server, tmp_path):  # noqa: F811
    """Honest: the laptop makes Q in Mine, with items it deletes again, while
    the second device shares Mine with Bob. Q's key folds into Mine's. What
    never left the laptop stays in its trash, and restored it waits, named: it
    was typed for the admin alone (package 3.2). Moved into Q by the user it goes out."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    second, other = _new_desktop(url, tmp_path, "second")
    q = lap.create_node("Q", parent_id=t["mine"])
    r, a = lap.create_node("R", parent_id=q), lap.create_entry(q, "a", _pw("a"))
    lap.delete_entry(a)
    lap.delete_node(r)
    _share_with_logged_member(url, second, t["bob_id"], t["mine"], "read")
    other.push()
    client.pull()
    assert client.push()["conflicts"] == []
    trash.restore_entry(lap, a)
    assert not {r, a} & {o["id"] for o in db._storage["vault_objects"]}
    trash.restore_node(lap, r)
    assert client.push()["reseal_waits"] == dict.fromkeys((r, a), misplaced.SEALED_FOR_OTHERS)
    assert not {r, a} & {o["id"] for o in db._storage["vault_objects"]}
    lap.move_entry(a, q)
    lap.move_node(r, q)
    assert client.push()["conflicts"] == []
    assert _reads(t["bob"], url, a) == "a"
    assert _header(db, r) == _header(db, a) == _key_of(second, t["mine"])


def test_a_delete_a_waiting_rekey_names_goes_under_the_key_its_folder_folds_into(server, tmp_path):  # noqa: F811
    """What a waiting re-key names goes out as it lies here, until package 3.3."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    second, other = _new_desktop(url, tmp_path, "second")
    a = lap.create_entry(lap.create_node("Q", parent_id=t["mine"]), "a", _pw("a"))
    with oplock.exclusive(lap.db.path):
        pending_states.set_rekey_batch(lap.db, {"object_ids": [a]})
    lap.delete_entry(a)
    _share_with_logged_member(url, second, t["bob_id"], t["mine"], "read")
    other.push()
    client.pull()
    row = lap.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (a,))
    assert misplaced.header_key(row["encrypted_meta"]) == _key_of(second, t["mine"])


@pytest.mark.parametrize("carol_in_fin", [True, False])
def test_a_folder_named_anew_in_place_stops_no_removal(server, tmp_path, carol_in_fin):  # noqa: F811
    """Alice's Deep in her Hers, which the forged move put into Ops: the admin
    names it anew on the laptop. The name stays under Fin's key; sent with the
    re-key of Ops, the server refused the whole of it, on every push."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin)
    alice, lap, client = t["alice"], t["laptop"], _client(t["laptop"], url)
    t["hers"] = alice.create_node("Hers", parent_id=t["fin"])
    deep = alice.create_node("Deep", parent_id=t["hers"])
    _client(alice, url).push()
    client.pull()
    _laundered(db, t, url, tmp_path, "hers")
    lap.rename_node(deep, "New")
    assert revocation.revoke_member(lap, client, t["carol_id"]) == (2 if carol_in_fin else 1)
    client.push()
    assert teamlog.current_key(local_team_state(lap.db), t["ops"]) == _key_of(lap, t["ops"])
    assert not local_team_state(lap.db).members[t["carol_id"]].active
    assert lap.read_node(deep)["name"] == "New"
    lap.move_node(deep, t["fin"])
    assert client.push()["conflicts"] == []
    _client(alice, url).pull()
    assert alice.read_node(deep)["name"] == "New"


def test_a_folder_of_a_member_in_the_admins_own_tree_can_be_named_anew(server, tmp_path):  # noqa: F811
    """B2 (1). Alice names Deep anew while the admin's second device moves her
    Hers into his own folder: the laptop holds Deep under Fin's key there. Its
    new name goes under the folder's key; under Fin's the server refuses it."""
    url, db = server
    t = _team(url, tmp_path)
    alice, lap, client = t["alice"], t["laptop"], _client(t["laptop"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    deep = alice.create_node("Deep", parent_id=hers)
    _client(alice, url).push()
    client.pull()
    second, other = _new_desktop(url, tmp_path, "second")
    alice.rename_node(deep, "Deeper")
    _client(alice, url).push()
    second.move_node(hers, t["mine"])
    _push_and_no_pull(other)  # else the new name goes along with it (package 3.2)
    for _ in range(2):
        client.pull()
        client.push()
    assert _header(db, deep) == _key_of(lap, t["fin"])
    lap.rename_node(deep, "New")
    assert client.push()["conflicts"] == []
    assert _header(db, deep) == _key_of(lap, t["mine"])
    assert not lap.db.fetchall("SELECT * FROM outbox")
    assert _new_desktop(url, tmp_path, "next")[0].read_node(deep)["name"] == "New"


@pytest.mark.parametrize("name,fields", [
    ({"name": 5}, None),
    ({"name": "y"}, {"fields": [5]}),
    ({"name": "y"}, {"fields": [{"key": "a"}]}),
    ({"name": "y"}, {"fields": [{"value": "a"}]}),
])
@pytest.mark.parametrize("device", ["web", "laptop"])
def test_what_no_client_writes_does_not_go_into_fin(server, tmp_path, device, name, fields):  # noqa: F811
    """B2 (2), (3). Alice, a Fin writer, and the server plant a folder whose
    name is no text, or an item whose fields are none, in Ops under Fin's key.
    The removal of Carol re-keys Fin: it does not sign that into Fin."""
    url, db = server
    t = _team(url, tmp_path)
    alice, lap = t["alice"], t["laptop"]
    y = alice.create_node("y", parent_id=t["fin"]) if fields is None else alice.create_entry(t["fin"], "y", _pw("a"))
    _client(alice, url).push()
    plain = [json.dumps(part).encode() for part in (name, fields) if part is not None]
    _serve(db, t, y, "alice", t["ops"], 2, _sealed(t, y, _key_of(lap, t["fin"]), 2, *plain))
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
        finally:
            tab.kill()
    else:
        client = _client(lap, url)
        client.pull()
        assert revocation.revoke_member(lap, client, t["carol_id"]) == 2
        assert client.push()["conflicts"] == []
    row = _server_object(db, y)
    assert (row["parent_ref"], row["signature_user_id"], row["version"]) == (t["ops"], t["alice_id"], 2)


def test_a_folder_whose_place_is_gone_goes_back_to_the_root(server, tmp_path):  # noqa: F811
    """B2 (4). Mine lies in the admin's Old; his second device moves Mine out
    and deletes Old, and the server hands the laptop Carol's forged copy of
    Mine instead. The laptop undoes her move: not below the deleted Old."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    old = lap.create_node("Old")
    lap.move_node(t["mine"], old)
    client.push()
    second, other = _new_desktop(url, tmp_path, "second")
    second.move_node(t["mine"], second.db.get_meta("root_node_id"))
    second.delete_node(old)
    other.push()
    _forge_folder(db, t, t["mine"])
    client.pull()
    assert lap.db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (old,))["is_deleted"]
    root = lap.db.get_meta("root_node_id")
    assert lap.read_node(t["mine"])["parent_id"] == root
    assert client.push()["conflicts"] == []
    assert _server_object(db, t["mine"])["parent_ref"] == root
    assert _server_object(db, old)["is_deleted"]
    assert lap.get_field_value(t["s"], "password") == "own"
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, t["s"]) == "own"


def test_nothing_goes_under_a_key_that_is_itself_replaced(server, tmp_path):  # noqa: F811
    """B2 (5). x, under Fin's replaced key, sits in Ops, whose readers may all
    read Fin; the laptop still has Ops on the key Carol's removal replaced.
    x waits: under that key Carol, who holds it, would read it."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    fin = _key_of(lap, t["fin"])
    assert revocation.revoke_member(lap, client, t["bob_id"]) == 1
    assert client.push()["conflicts"] == []
    before = _key_of(lap, t["ops"])
    assert revocation.revoke_member(lap, client, t["carol_id"]) == 2
    assert client.push()["conflicts"] == []
    team = local_team_state(lap.db)
    assert not misplaced.widens(team, fin, t["ops"])
    pair = (fin.encode(), t["sub"])
    # A key from before the log is the core's to judge (reseal_targets), not the user's to move.
    assert not reseal_plan.narrows_to(lap.db, team, set(), _key_of(lap, t["mine"]), t["ops"], _key_of(lap, t["ops"]))
    with lap.db.transaction():
        lap.db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (t["ops"], t["sub"]))
        for key, narrows in ((_key_of(lap, t["ops"]), True), (before, False)):
            lap.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (key, t["sub"]))
            assert reseal_plan.narrows_to(lap.db, team, set(), fin, t["sub"], key) is narrows
            to = client._successor_targets([pair])[pair]
            assert (to[0] == key) if narrows else isinstance(to, Exception), to


@pytest.mark.parametrize("edited", ["before_the_pull", "after_it"])
def test_an_unsent_edit_is_not_replaced_by_the_copy_a_pull_refused(server, tmp_path, edited):  # noqa: F811
    """B2 (6). Alice's edit of y lands while the admin's second device moves
    her folder to Ops; the laptop refuses her copy there and keeps it. It does
    not go over an edit of y the laptop has not sent, then or later."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    alice, hers_client = t["alice"], _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("before"))
    hers_client.push()
    client.pull()
    second, other = _new_desktop(url, tmp_path, "second")
    values = ["alice2"]
    if edited == "before_the_pull":
        lap.update_entry(y, fields=_pw("mine"))
        values = ["alice2", "alice3", "alice4", "alice5"]  # above the laptop's own version
    for value in values:
        alice.update_entry(y, fields=_pw(value))
        hers_client.push()
    second.move_node(hers, t["ops"])
    _push_and_no_pull(other)  # else her edit goes along to Ops with it (package 3.2)
    client.pull()
    assert y in lap.db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)
    if edited == "after_it":
        assert lap.get_field_value(y, "password") == "alice2"
        lap.update_entry(y, fields=_pw("mine"))
        client.push()
        client.pull()
    assert lap.get_field_value(y, "password") == "mine"
    assert [row["object_id"] for row in lap.db.fetchall(
        "SELECT object_id FROM outbox WHERE kind = 'write' AND object_id = ?", (y,))] == [y]
